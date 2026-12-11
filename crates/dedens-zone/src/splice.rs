//! A version made from the last by building again only the names a change touches, the others copied (D231):
//! [`Zone::splice`] of a [`Changeset`], [`Zone::replace`] of the records under some names.
//!
//! A splice takes the zone's nodes in order, copies each the change leaves alone with the empty non-terminals
//! before it, and puts the touched names' new nodes in their places. The nodes copied keep what they were found to
//! be, which holds only while the change cuts nothing: the zone is unsigned and no touched name is a cut, below
//! one, or the owner of a DNSSEC type. Any other change is [`Zone::apply`]'s, which builds the whole zone again.
//! A node copied shares its name, `RRset`s and hosts with the last version's: a copy is a few counts, no allocation.

use std::sync::Arc;

use dedens_proto::rdata::RData;
use dedens_proto::{MAX_KEY_LEN, Name, Record, RecordType};

use crate::builder::{
    Builder, Names, empty_non_terminals, host_types, hosts_of, is_wildcard, set_hosts, soa_of,
};
use crate::denial::{Denial, Links};
use crate::difference::{Sink, change, decoded, merge, pairs};
use crate::keys::Spliced;
use crate::node::{Host, host_of};
use crate::{Changeset, Kind, Limits, Loaded, Node, Place, Report, Updated, Zone};

/// Names whose records [`Zone::replace`] replaces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unit {
    /// The name alone.
    Name(Name<'static>),
    /// The name and every name below it.
    Below(Name<'static>),
}

impl Unit {
    /// Whether `name` is among the unit's names.
    fn holds(&self, name: &Name<'_>) -> bool {
        match self {
            Self::Name(unit) => unit == name,
            Self::Below(unit) => name.is_within(unit),
        }
    }
}

/// The types a splice leaves to [`Zone::apply`]: a DNAME cuts the zone (RFC 6672 §2.4), and the DNSSEC types make
/// a chain or a signed apex, which the copied nodes would not know of.
const UNSPLICED: [RecordType; 5] = [
    RecordType::DNAME,
    RecordType::DNSKEY,
    RecordType::NSEC,
    RecordType::NSEC3,
    RecordType::NSEC3PARAM,
];

impl Zone {
    /// The zone after `changeset`, as [`Zone::apply`] gives it, at the cost of the names the changeset touches and
    /// a copy of the rest, not a build of the whole zone (D231).
    ///
    /// A change a splice cannot make, as the module says, or that fails a check, is [`Zone::apply`]'s, whose report
    /// is the one returned. The report of a splice warns of the touched names only: the others were warned of
    /// when their version was built.
    ///
    /// # Errors
    ///
    /// The errors of [`Zone::apply`].
    pub fn splice(&self, changeset: &Changeset, limits: &Limits) -> Result<Loaded, Report> {
        match self.splice_changeset(changeset, limits) {
            Some(loaded) => Ok(loaded),
            None => self.apply(changeset, limits),
        }
    }

    fn splice_changeset(&self, changeset: &Changeset, limits: &Limits) -> Option<Loaded> {
        let mut touched: Vec<&Name<'static>> = [changeset.from_soa(), changeset.to_soa()]
            .into_iter()
            .chain(changeset.removed())
            .chain(changeset.added())
            .map(|record| &record.name)
            .collect();
        touched.sort_unstable();
        touched.dedup();
        let mut builder = Builder::for_zone(self, "zone".to_owned(), limits);
        let file = builder.file("changeset".to_owned());
        let mut positions = Vec::with_capacity(touched.len());
        for name in touched {
            // An empty non-terminal holds nothing to build again: a record added at one is a new node, and the
            // merge regenerates the empty non-terminals around it.
            if let Some(at) = self.keys.position(name)
                && let Some((name, node)) = self.nodes.get(at)
                && holds(node)
            {
                builder.seed(name, node);
                positions.push(at);
            }
        }
        change(&mut builder, file, changeset);
        let names = builder.finish_names().ok()?;
        self.spliced(positions, names, limits)
    }

    /// The zone with the records of `units` replaced by `records`, with the changeset from this version: what
    /// [`Zone::diff`] of this zone and the one built from all its records but those of `units`, and `records`, would
    /// give, at the cost of the units' names and a copy of the rest (D231). The units' names hold the records the
    /// same `records` give them, in the same order, as a build from them does.
    ///
    /// `None` when a record is outside the units, when the change is not one a splice makes (the module says which)
    /// or fails a check, or when the units' records hold no SOA ahead of this one: building the zone in full says
    /// why.
    #[must_use]
    pub fn replace(
        &self,
        units: &[Unit],
        records: impl IntoIterator<Item = Record<'static>>,
        limits: &Limits,
    ) -> Option<Updated> {
        let mut builder = Builder::for_zone(self, "zone".to_owned(), limits);
        let at = Place {
            file: 0,
            line: 0,
            column: 0,
        };
        for record in records {
            if !units.iter().any(|unit| unit.holds(&record.name)) {
                return None;
            }
            builder.add(at, decoded(&record));
        }
        let names = builder.finish_names().ok()?;
        let mut positions: Vec<usize> = units.iter().flat_map(|unit| self.unit(unit)).collect();
        positions.sort_unstable();
        positions.dedup();
        let (mut removed, mut added) = (Vec::new(), Vec::new());
        let mut sink = Sink {
            class: self.class,
            removed: &mut removed,
            added: &mut added,
        };
        let old = positions
            .iter()
            .filter_map(|at| self.nodes.get(*at))
            .map(|(name, node)| (name, node));
        let new = names.nodes.iter().map(|(name, node)| (name, node));
        for (name, old, new) in merge(old, new) {
            for (rtype, old, new) in merge(pairs(rrsets(old)), pairs(rrsets(new))) {
                sink.set(name, *rtype, old, new);
            }
        }
        let (soa, ttl, _) = names
            .nodes
            .iter()
            .find(|(name, _)| *name == self.apex)
            .and_then(|(_, apex)| soa_of(apex))?;
        let to = Record::new(self.apex.clone(), self.class, ttl, &RData::Soa(soa));
        let changeset = Changeset::new(self.soa_record(), to, removed, added).ok()?;
        let loaded = self.spliced(positions, names, limits)?;
        Some(Updated { changeset, loaded })
    }

    /// The positions of the nodes of `unit` that hold a record.
    fn unit(&self, unit: &Unit) -> Vec<usize> {
        let mut buf = [0; MAX_KEY_LEN];
        let holding = |at: &usize| self.nodes.get(*at).is_some_and(|(_, node)| holds(node));
        match unit {
            Unit::Name(name) => self
                .keys
                .position(name)
                .into_iter()
                .filter(holding)
                .collect(),
            Unit::Below(name) => {
                let key = name.key(&mut buf);
                let start = self.keys.search(key).unwrap_or_else(|at| at);
                // Every name below sorts after the name and before the next not below it (RFC 4034 §6.1), and its
                // key starts with the name's.
                (start..self.keys.len())
                    .take_while(|at| self.keys.get(*at).is_some_and(|k| k.starts_with(key)))
                    .filter(holding)
                    .collect()
            }
        }
    }

    /// The zone with the nodes at `positions` replaced by the new ones of `names`: `None` when the change is not one
    /// a splice makes, or the zone it gives is past a bound of `limits`.
    fn spliced(&self, positions: Vec<usize>, names: Names, limits: &Limits) -> Option<Loaded> {
        if !matches!(self.denial, Denial::Unsigned) {
            return None;
        }
        let Names {
            nodes: news,
            records,
            rdata_bytes,
            report,
        } = names;
        let mut buf = [0; MAX_KEY_LEN];
        let mut replaced = positions;
        // Each new node with where it goes: before the old node there, or in its place.
        let mut placed = Vec::with_capacity(news.len());
        // The keys of the new names that have an address and had none: hosts written in other nodes may be theirs.
        let mut gained = Vec::new();
        for (name, node) in news {
            let found = self.keys.search(name.key(&mut buf));
            let at = found.unwrap_or_else(|at| at);
            let old = found
                .ok()
                .and_then(|at| self.nodes.get(at))
                .map(|(_, node)| node);
            let ns_below = name != self.apex && node.rrset(RecordType::NS).is_some();
            if !spliceable(&node) || ns_below || self.below_cut(&name, at, old) {
                return None;
            }
            if old.is_some_and(holds) {
                replaced.push(at);
            }
            if gains_address(&node, old) {
                gained.push(name.key(&mut buf).to_vec());
            }
            placed.push((at, name, node));
        }
        replaced.sort_unstable();
        replaced.dedup();
        let (mut old_records, mut old_bytes) = (0, 0);
        for &at in &replaced {
            let (_, node) = self.nodes.get(at)?;
            if !spliceable(node) || node.kind != Kind::Authoritative {
                return None;
            }
            for (_, set) in node.rrsets.iter() {
                old_records += set.rdatas.len();
                old_bytes += set.rdatas.iter().map(|r| r.wire().len()).sum::<usize>();
            }
        }
        let records = self
            .records
            .checked_sub(old_records)?
            .checked_add(records)?;
        let rdata_bytes = self
            .rdata_bytes
            .checked_sub(old_bytes)?
            .checked_add(rdata_bytes)?;
        if records > limits.records || rdata_bytes > limits.rdata_bytes {
            return None;
        }
        let Merged {
            mut nodes,
            keys,
            moved,
            mut found,
        } = self.merge(&replaced, placed)?;
        if nodes.len() > limits.names_bound() {
            return None;
        }
        let (apex_name, apex) = nodes.first()?;
        if *apex_name != self.apex || apex.rrset(RecordType::NS).is_none() {
            return None;
        }
        let (soa, soa_ttl, soa_rdata) = soa_of(apex)?;
        renumber(&mut nodes, &moved, &gained, &mut found);
        found.sort_unstable();
        found.dedup();
        let found = found
            .into_iter()
            .map(|at| (at, hosts_of(&nodes, &keys, at)))
            .collect();
        set_hosts(&mut nodes, found);
        let zone = Self {
            apex: self.apex.clone(),
            class: self.class,
            soa,
            soa_ttl,
            soa_rdata,
            nodes,
            keys,
            records,
            rdata_bytes,
            denial: Denial::Unsigned,
        };
        Some(Loaded { zone, report })
    }

    /// Whether a new node of `name`, going at `at` of the nodes, in the place of `old` if it is there, is at or
    /// below a cut, which a splice leaves to [`Zone::apply`]: the cut is the old node before, or that node's cut. An
    /// old node holding a DNAME is refused as a node replaced is, not being [`spliceable`].
    fn below_cut(&self, name: &Name<'_>, at: usize, old: Option<&Node>) -> bool {
        if let Some(old) = old {
            return !matches!(old.kind, Kind::Authoritative | Kind::EmptyNonTerminal);
        }
        let Some((before, node)) = at.checked_sub(1).and_then(|at| self.nodes.get(at)) else {
            // Before the apex: outside the zone, which a build refuses.
            return true;
        };
        match node.kind {
            Kind::Delegation => name.is_within(before),
            Kind::Occluded { cut } => self
                .nodes
                .get(cut)
                .is_none_or(|(cut, _)| name.is_within(cut)),
            Kind::Authoritative => node.dname && name.is_within(before),
            Kind::EmptyNonTerminal => false,
        }
    }

    /// The nodes of the zone with those at `replaced` left out and those `placed` put in. `None` when a node
    /// copied holds NSEC3 records: whether it serves the proofs only is the zone's to say again.
    fn merge(
        &self,
        replaced: &[usize],
        placed: Vec<(usize, Name<'static>, Node)>,
    ) -> Option<Merged> {
        let old = &self.nodes;
        let count = old.len() + placed.len();
        let mut nodes: Vec<(Name<'static>, Node)> = Vec::with_capacity(count);
        let mut keys = Spliced::with_capacity(count, self.keys.byte_len());
        let mut moved = vec![None; old.len()];
        let mut found = Vec::with_capacity(placed.len());
        let mut placed = placed.into_iter().peekable();
        let mut replaced = replaced.iter().peekable();
        let apex_labels = self.apex.label_count();
        let mut buf = [0; MAX_KEY_LEN];
        // The last old node that holds a record, and the last new one, which is an old one copied or a new one: an
        // old node comes after the same empty non-terminals when the one before it is the same.
        let mut last_old: Option<usize> = None;
        let mut last = Last::Start;
        for at in 0..=old.len() {
            while let Some((_, name, node)) = placed.next_if(|(to, ..)| *to == at) {
                let previous = last
                    .position()
                    .and_then(|at| nodes.get(at))
                    .map(|(name, _)| name);
                for ent in empty_non_terminals(previous, &name, apex_labels) {
                    let node = empty_non_terminal(&ent);
                    keys.push(ent.key(&mut buf));
                    nodes.push((ent, node));
                }
                keys.push(name.key(&mut buf));
                found.push(nodes.len());
                last = Last::New(nodes.len());
                nodes.push((name, node));
            }
            let Some((name, node)) = old.get(at) else {
                break;
            };
            if replaced.next_if_eq(&&at).is_some() {
                last_old = Some(at);
                continue;
            }
            if !holds(node) {
                continue;
            }
            if node.rrset(RecordType::NSEC3).is_some() {
                return None;
            }
            // After the old node before it, a node comes after the same empty non-terminals, copied with it.
            let from = if let (Last::Old { old, .. }, Some(before)) = (last, last_old)
                && old == before
            {
                before + 1
            } else {
                let previous = last
                    .position()
                    .and_then(|at| nodes.get(at))
                    .map(|(name, _)| name);
                for ent in empty_non_terminals(previous, name, apex_labels) {
                    let node = empty_non_terminal(&ent);
                    keys.push(ent.key(&mut buf));
                    nodes.push((ent, node));
                }
                at
            };
            keys.extend(&self.keys, from..at + 1);
            for (copied, (name, node)) in old.get(from..=at)?.iter().enumerate() {
                let mut node = node.clone();
                if let Kind::Occluded { cut } = node.kind {
                    let cut = moved.get(cut).copied().flatten()?;
                    node.kind = Kind::Occluded { cut };
                }
                *moved.get_mut(from + copied)? = Some(nodes.len());
                nodes.push((name.clone(), node));
            }
            last_old = Some(at);
            last = Last::Old {
                old: at,
                new: nodes.len() - 1,
            };
        }
        Some(Merged {
            nodes,
            keys: keys.finish(),
            moved,
            found,
        })
    }
}

/// The nodes [`Zone::merge`] makes.
struct Merged {
    nodes: Vec<(Name<'static>, Node)>,
    keys: crate::keys::Keys,
    /// Where each old node went, none when left out.
    moved: Vec<Option<usize>>,
    /// The positions of the new nodes, whose hosts are to be found.
    found: Vec<usize>,
}

/// The hosts of `nodes` pointed to where their node `moved`, the positions of the nodes whose hosts are to be found
/// again added to `found`: a host's node left out, or a host with no address that one of `gained` may now give one.
fn renumber(
    nodes: &mut [(Name<'static>, Node)],
    moved: &[Option<usize>],
    gained: &[Vec<u8>],
    found: &mut Vec<usize>,
) {
    for (at, (_, node)) in nodes.iter_mut().enumerate() {
        let mut lost = false;
        if let Some(hosts) = node.hosts.as_mut() {
            let to = |host: &Host| {
                usize::try_from(host.node)
                    .ok()
                    .and_then(|from| moved.get(from).copied().flatten())
                    .and_then(|to| u32::try_from(to).ok())
            };
            lost = hosts.iter().any(|host| to(host).is_none());
            // Shared with the node copied from: a copy of its own only when a host moved.
            if hosts
                .iter()
                .any(|host| to(host).is_some_and(|to| to != host.node))
            {
                for host in Arc::make_mut(hosts).iter_mut() {
                    host.node = to(host).unwrap_or(host.node);
                }
            }
        }
        if lost || (!gained.is_empty() && unresolved(node, gained)) {
            found.push(at);
        }
    }
}

/// The last node with a record a merge put in the new nodes.
#[derive(Clone, Copy)]
enum Last {
    /// None yet.
    Start,
    /// An old node copied, from `old` to `new`.
    Old { old: usize, new: usize },
    /// A new node, at `new`.
    New(usize),
}

impl Last {
    /// Where the node is in the new nodes, none at the start.
    const fn position(self) -> Option<usize> {
        match self {
            Self::Start => None,
            Self::Old { new, .. } | Self::New(new) => Some(new),
        }
    }
}

/// The node of the empty non-terminal `name`.
fn empty_non_terminal(name: &Name<'_>) -> Node {
    Node {
        kind: Kind::EmptyNonTerminal,
        wildcard: is_wildcard(name),
        dname: false,
        proof_only: false,
        nsec3: Links::default(),
        rrsets: Arc::default(),
        signatures: Vec::new(),
        hosts: None,
    }
}

/// The `RRset`s of `node`, none when there is no node.
fn rrsets(node: Option<&Node>) -> &[(RecordType, crate::RrSet)] {
    node.map_or(&[], |node| &node.rrsets[..])
}

/// Whether `node` holds a record: no empty non-terminal.
fn holds(node: &Node) -> bool {
    !node.rrsets.is_empty() || !node.signatures.is_empty()
}

/// Whether `node` has an address an answer may carry for a host.
fn addressed(node: &Node) -> bool {
    node.rrset(RecordType::A).is_some() || node.rrset(RecordType::AAAA).is_some()
}

/// Whether `node`, in the place of `old`, gives its name an address it had not: a host with none may now have one.
fn gains_address(node: &Node, old: Option<&Node>) -> bool {
    addressed(node) && !old.is_some_and(addressed)
}

/// Whether a splice may touch `node`: no signature, no type of [`UNSPLICED`].
fn spliceable(node: &Node) -> bool {
    node.signatures.is_empty() && !UNSPLICED.iter().any(|t| node.rrset(*t).is_some())
}

/// Whether a host of `node` with no address found is one of `gained`, the sorted keys of names that now have one.
fn unresolved(node: &Node, gained: &[Vec<u8>]) -> bool {
    host_types(node.kind).iter().any(|&rtype| {
        let (Some(set), hosts) = (node.rrset(rtype), node.hosts(rtype)) else {
            return false;
        };
        // A host is found once, at the first record naming it: as many hosts as records, every one is found.
        hosts.len() < set.rdatas.len()
            && set.rdatas.iter().enumerate().any(|(at, rdata)| {
                let mut buf = [0; MAX_KEY_LEN];
                !hosts
                    .iter()
                    .any(|host| usize::try_from(host.rdata).is_ok_and(|rdata| rdata == at))
                    && host_of(rdata).is_some_and(|host| {
                        let key = host.key(&mut buf);
                        gained.binary_search_by(|k| k.as_slice().cmp(key)).is_ok()
                    })
            })
    })
}
