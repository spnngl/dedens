//! [`Mirror::build`]: a [`Version`] of the cluster domain, its zone and reverse zones, from what the mirror holds
//! (D221, D225). Each version is whole and immutable (D204, D208): a change builds the next from the mirror, as the
//! bench found a change applied to the last version (`Zone::apply`) as costly as a full build, the changes given
//! (`docs/benchmarks.md` "Kubernetes zone build (D225)").
//!
//! The records are those of the Kubernetes DNS specification (`kubernetes/dns` `docs/specification.md`) §2.2 to §2.5
//! as D221 lists them, each made once per name and data: the API does not keep a Service's or a slice's ports, nor a
//! slice's addresses, unique (D223).

use std::cmp::Ordering;
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use dedens_proto::rdata::{RData, Soa, Srv, Txt};
use dedens_proto::{Class, Name, Record, Serial, Ttl};
use dedens_zone::{Limits, Report, Zone};

use crate::mirror::{Held, Mirror, Slices, Stored};
use crate::{Label, Protocol, Service, ServiceKind, Settings};

/// The SOA's refresh, retry and expire, `CoreDNS`'s (`plugin/backend_lookup.go`, `SOA`).
const REFRESH: u32 = 7200;
/// See [`REFRESH`].
const RETRY: u32 = 1800;
/// See [`REFRESH`].
const EXPIRE: u32 = 86400;
/// The longest TTL of the SOA record itself: `CoreDNS` caps it at 300 s (`SOA`).
const MAX_SOA_TTL: u32 = 300;
/// The specification's version, `dns-version.<zone>`'s TXT (§2.2). Its TTL is the zone's, as kubeadm's `CoreDNS`
/// answers: the plugin's 28800 s (`kubernetes.go`, `Records`) capped by the Corefile's `cache 30`
/// (`plugin/cache/cache.go`, `WriteMsg`), step 01's capture `dns-version.TXT`.
const SPEC_VERSION: &[u8] = b"1.1.0";
/// The SRV weights of a name share this (`CoreDNS` `SRV`, `backend_lookup.go`: 100 split between the records).
const WEIGHTS: u16 = 100;

/// A version of the cluster domain: what step 08 swaps in whole.
#[derive(Debug, Clone)]
pub struct Version {
    /// The cluster domain's zone.
    pub zone: Zone,
    /// The reverse zones, in [`Settings::reverse`](crate::Settings::reverse)'s order.
    pub reverse: Vec<Zone>,
    /// The Namespaces held: whose pod names D224 answers.
    pub namespaces: BTreeSet<Label>,
    /// The serial of every zone of the version.
    pub serial: Serial,
    /// What the version's bounds left out.
    pub left_out: LeftOut,
    /// Whether `ns.dns.<zone>` has an address: false when [`Settings::ns_service`](crate::Settings::ns_service) is
    /// `None` or names no Service with a `clusterIP`, for the caller to log.
    pub ns_addressed: bool,
}

/// What a version's bounds left out ([`Bounds`](crate::Bounds)): gauges, the caller logs when one leaves 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LeftOut {
    /// Services whose records would have passed `bounds.records`: whole Services are left out, taken in the order
    /// their keys came, so a Service that no longer fits leaves room for a newer, smaller one.
    pub services: usize,
    /// Services whose records would have passed `bounds.records_per_service`, left out whole.
    pub oversized: usize,
    /// A Service's ready endpoints past `bounds.endpoints`, the newest slice's first. An SRV name holds a record per
    /// endpoint kept at most, as the API refuses a slice's port names repeated.
    pub endpoints: usize,
    /// Names that would pass 255 bytes, or whose label 63 (`_` and a port name of 63): a Service's, all its records
    /// left out with it, an endpoint's, an SRV record's.
    pub names: usize,
    /// PTR targets of an address past `bounds.endpoints`: an address keeps that many, the first by the age of their
    /// Service, then by name, so that Services sharing an address cannot make a PTR set past the records a set may
    /// hold.
    pub pointers: usize,
}

/// A version that could not be built.
#[derive(Debug, Clone, thiserror::Error)]
pub enum BuildError {
    /// `ns.dns.<zone>`, `hostmaster.<zone>` or `dns-version.<zone>` would pass 255 bytes.
    #[error("the cluster domain {0} is too long for the names of its apex")]
    TooLong(Name<'static>),
    /// A zone was refused (a bug: the records are generated within the zone's limits).
    #[error("the zone {apex} built from the cluster is refused: {report}")]
    Zone {
        /// The zone's apex.
        apex: Name<'static>,
        /// Why.
        report: Report,
    },
}

/// The serial of a version built at `now`, Unix seconds: the clock's low 32 bits, or `last` plus one when that is
/// not ahead of `last` (RFC 1982 §3.2), so each serial is ahead of the one before. Builds at least a second apart
/// ([`Debounce::pause`](crate::Debounce::pause)) keep the clock ahead of `last`, so that the serial follows the
/// clock and a restart, which starts from it, does not go back (a secondary refuses a serial going back, D215).
#[must_use]
pub fn next_serial(now: u64, last: Option<Serial>) -> Serial {
    // The low 32 bits: serials wrap (RFC 1982 §3.1).
    let [a, b, c, d, ..] = now.to_le_bytes();
    let clock = Serial::new(u32::from_le_bytes([a, b, c, d]));
    match last {
        Some(last) if clock.partial_cmp(&last) != Some(Ordering::Greater) => {
            Serial::new(last.get().wrapping_add(1))
        }
        _ => clock,
    }
}

/// The Service an address is of, and the name its PTR points to: of two Services, the first by namespace and name
/// (D225).
type Owner<'m> = (&'m Label, &'m Label, Name<'static>);

/// The records every version has: the apex's of the zone, and of each reverse zone.
struct Apex {
    /// The zone's.
    zone: Vec<Record<'static>>,
    /// Each reverse zone's, in [`Settings::reverse`](crate::Settings::reverse)'s order.
    reverse: Vec<Vec<Record<'static>>>,
    /// Whether `ns.dns.<zone>` has an address.
    ns_addressed: bool,
}

impl Mirror {
    /// The version of what the mirror holds, with `serial` ([`next_serial`]).
    ///
    /// # Errors
    ///
    /// [`BuildError`] when the cluster domain is too long for its apex's names, or a zone is refused.
    pub fn build(&self, serial: Serial) -> Result<Version, BuildError> {
        let settings = &self.settings;
        let ttl = settings.ttl.get();
        let Apex {
            zone: mut records,
            mut reverse,
            ns_addressed,
        } = self.apex(serial)?;
        let mut budget = (settings.bounds.records)
            .saturating_sub(records.len() + reverse.iter().map(Vec::len).sum::<usize>());
        let mut left_out = LeftOut::default();
        // The addresses of Services, each with its Service; the (address, Service's rank by age, name) of endpoints.
        let mut services: BTreeMap<IpAddr, Owner<'_>> = BTreeMap::new();
        let mut endpoints: BTreeSet<(IpAddr, usize, Name<'static>)> = BTreeSet::new();
        let bound = settings.bounds.endpoints;
        for (rank, (namespace, held, slices)) in self.by_age().into_iter().enumerate() {
            let service = &held.object;
            let built = Built::of(settings, service, slices);
            if built.oversized {
                left_out.oversized += 1;
                continue;
            }
            // The PTR records are counted as made, so a Service over the version's remaining records is left out
            // whole; those of an address another Service has, or outside every reverse zone, are counted without
            // being written.
            let cost = built.records.len() + built.pointers.len();
            if cost > budget {
                left_out.services += 1;
                continue;
            }
            budget -= cost;
            left_out.endpoints += built.endpoints;
            left_out.names += built.names;
            records.extend(built.records);
            for (address, target, of_endpoint) in built.pointers {
                if of_endpoint {
                    endpoints.insert((address, rank, target));
                    continue;
                }
                let owner = (namespace, service.name(), target);
                match services.entry(address) {
                    Entry::Vacant(entry) => {
                        entry.insert(owner);
                    }
                    Entry::Occupied(mut entry) => {
                        if owner < *entry.get() {
                            entry.insert(owner);
                        }
                    }
                }
            }
        }
        // `CoreDNS` `serviceRecordForIP` (`reverse.go`): the Service whose address it is, else each endpoint's name.
        // An address keeps `bound` endpoint targets, the first by the age of their Service, then by name, as the set
        // orders them.
        let mut kept: (Option<IpAddr>, usize) = (None, 0);
        let endpoint_targets = (endpoints.iter())
            .filter(|(address, ..)| !services.contains_key(address))
            .filter(|(address, ..)| {
                kept = match kept {
                    (Some(last), n) if last == *address => (Some(last), n + 1),
                    _ => (Some(*address), 1),
                };
                let keep = kept.1 <= bound;
                left_out.pointers += usize::from(!keep);
                keep
            })
            .map(|(address, _, target)| (*address, target));
        let targets = (services.iter())
            .map(|(&address, (_, _, target))| (address, target))
            .chain(endpoint_targets);
        for (address, target) in targets {
            let owner = Name::reverse(address);
            let within = (settings.reverse.iter().enumerate())
                .filter(|(_, apex)| owner.is_within(apex))
                .max_by_key(|(_, apex)| apex.label_count());
            if let Some((n, _)) = within {
                let ptr = RData::Ptr(target.clone());
                reverse[n].push(Record::new(owner, Class::IN, ttl, &ptr));
            }
        }
        let limits = Limits {
            // A headless Service's name holds an address per ready endpoint.
            records_per_rrset: Limits::default().records_per_rrset.max(bound),
            ..Limits::default()
        };
        let load = |apex: &Name<'static>, records: Vec<Record<'static>>| {
            Zone::from_records(apex.clone(), records, &limits)
                .map(|loaded| loaded.zone)
                .map_err(|report| BuildError::Zone {
                    apex: apex.clone(),
                    report,
                })
        };
        Ok(Version {
            zone: load(&settings.zone, records)?,
            reverse: (settings.reverse.iter().zip(reverse))
                .map(|(apex, records)| load(apex, records))
                .collect::<Result<_, _>>()?,
            namespaces: self.namespaces.clone(),
            serial,
            left_out,
            ns_addressed,
        })
    }

    /// The apex's records (D221): the SOA and NS of the zone and of each reverse zone, `ns.dns.<zone>`'s addresses,
    /// `dns-version.<zone>`'s TXT.
    fn apex(&self, serial: Serial) -> Result<Apex, BuildError> {
        let settings = &self.settings;
        let zone = &settings.zone;
        let ttl = settings.ttl.get();
        let (ns, mailbox, version) =
            apex_names(zone).ok_or_else(|| BuildError::TooLong(zone.clone()))?;
        let mut records = soa_ns(zone, &ns, &mailbox, serial, ttl);
        let glue = settings.ns_service.as_ref().and_then(|key| {
            let held = self.spaces.get(&key.namespace)?.services.get(&key.name)?;
            match held.object.kind() {
                ServiceKind::Cluster(addresses) => Some(addresses),
                _ => None,
            }
        });
        for &address in glue.into_iter().flatten() {
            records.push(address_record(ns.clone(), ttl, address));
        }
        // `Txt::new` refuses only a string past 255 bytes.
        records.extend(
            Txt::new([SPEC_VERSION])
                .ok()
                .map(|text| Record::new(version, Class::IN, ttl, &RData::Txt(text))),
        );
        Ok(Apex {
            zone: records,
            reverse: (settings.reverse.iter())
                .map(|apex| soa_ns(apex, &ns, &mailbox, serial, ttl))
                .collect(),
            ns_addressed: glue.is_some(),
        })
    }

    /// The Services in a version, with their namespace and slices, the oldest key first: the order the bounds
    /// leave the newest out by.
    fn by_age(&self) -> Vec<(&Label, &Held<Service>, Option<&Slices>)> {
        let mut services: Vec<(&Label, &Held<Service>, Option<&Slices>)> = (self.spaces.iter())
            .filter(|(namespace, _)| self.visible(namespace.as_str()))
            .flat_map(|(namespace, space)| {
                (space.services.iter())
                    .map(move |(name, held)| (namespace, held, space.slices.get(name)))
            })
            .collect();
        services.sort_unstable_by_key(|(_, held, _)| held.seq);
        services
    }
}

/// The SRV records of a Service, by owner.
type SrvSets = BTreeMap<Name<'static>, SrvSet>;

/// The SRV records of a name.
#[derive(Default)]
struct SrvSet {
    /// Their ports and targets, each once.
    records: BTreeSet<(u16, Name<'static>)>,
    /// What their weight divides 100 by: one per address of a target and port, as `CoreDNS` counts its entries
    /// before it drops the records repeated (`SRV`, `backend_lookup.go`), so that the two records of two dual-stack
    /// endpoints weigh 25 each, step 01's capture `_sql._tcp.db.SRV`.
    entries: usize,
}

/// The records of a Service, and the PTR targets of its addresses.
#[derive(Default)]
struct Built {
    /// The records.
    records: Vec<Record<'static>>,
    /// Each address, the name it is of, and whether it is an endpoint's.
    pointers: Vec<(IpAddr, Name<'static>, bool)>,
    /// Endpoints left out by the bound.
    endpoints: usize,
    /// Records left out by a name too long.
    names: usize,
    /// The SRV records of `srv` sets so far, which become records at the end.
    srv_records: usize,
    /// Whether the Service's records and PTR targets pass `bounds.records_per_service`: the work stopped there, the
    /// rest of the fields are partial.
    oversized: bool,
}

impl Built {
    /// The records of `service` (D221), its endpoints those of `slices`, and its addresses' PTR targets when there
    /// is a reverse zone. Stops, [`oversized`](Self::oversized), once its records and PTR targets pass
    /// `bounds.records_per_service`: the bound applies to the work, not to its result alone.
    fn of(settings: &Settings, service: &Service, slices: Option<&Slices>) -> Self {
        let (zone, ttl) = (&settings.zone, settings.ttl.get());
        let pointers = !settings.reverse.is_empty();
        let mut built = Self::default();
        let labels = [
            service.name().as_str().as_bytes(),
            service.namespace().as_str().as_bytes(),
            b"svc",
        ];
        let Some(owner) = child(&labels, zone) else {
            built.names += 1;
            return built;
        };
        let mut srv = SrvSets::new();
        match service.kind() {
            // §2.3.1, §2.3.2, §2.3.3.
            ServiceKind::Cluster(addresses) => {
                for &address in addresses {
                    built
                        .records
                        .push(address_record(owner.clone(), ttl, address));
                    if pointers {
                        built.pointers.push((address, owner.clone(), false));
                    }
                }
                for port in service.ports() {
                    if let Some(name) = port.name() {
                        built.srv(
                            &mut srv,
                            &owner,
                            (name, port.protocol(), port.number().get()),
                            &owner,
                            addresses.len(),
                        );
                    }
                }
            }
            // §2.4.1, §2.4.2, §2.4.3.
            ServiceKind::Headless => {
                let mut slices: Vec<&Held<Stored>> =
                    slices.into_iter().flat_map(BTreeMap::values).collect();
                slices.sort_unstable_by_key(|held| held.seq);
                built.endpoints_of(settings, &slices, &owner, &mut srv);
            }
            // §2.5.
            ServiceKind::External(name) => {
                built.records.push(Record::new(
                    owner,
                    Class::IN,
                    ttl,
                    &RData::Cname(name.clone()),
                ));
            }
            ServiceKind::ExternalAddress(_) => {}
        }
        if built.is_over(settings) {
            built.oversized = true;
            return built;
        }
        for (name, set) in srv {
            let weight = (WEIGHTS / u16::try_from(set.entries.max(1)).unwrap_or(u16::MAX)).max(1);
            for (port, target) in set.records {
                let data = RData::Srv(Srv {
                    priority: 0,
                    weight,
                    port,
                    target,
                });
                built
                    .records
                    .push(Record::new(name.clone(), Class::IN, ttl, &data));
            }
        }
        built
    }

    /// The records of a headless Service's ready endpoints, the first `bound` of its slices in order, each once: an
    /// address and hostname that an earlier slice had adds nothing of a later one, its ports neither (`CoreDNS` adds
    /// the SRV of the later slice's ports, which only slices written by hand, not the controller, can differ in).
    fn endpoints_of(
        &mut self,
        settings: &Settings,
        slices: &[&Held<Stored>],
        owner: &Name<'static>,
        srv: &mut SrvSets,
    ) {
        let (ttl, bound) = (settings.ttl.get(), settings.bounds.endpoints);
        let pointers = !settings.reverse.is_empty();
        let mut seen: BTreeSet<(IpAddr, String)> = BTreeSet::new();
        let mut addresses: BTreeSet<IpAddr> = BTreeSet::new();
        for held in slices {
            let slice = &held.object.ready;
            for &(address, ref hostname) in &slice.endpoints {
                let host =
                    (hostname.as_ref()).map_or_else(|| dashed(address), |h| h.as_str().to_owned());
                if seen.contains(&(address, host.clone())) {
                    continue;
                }
                if seen.len() >= bound {
                    self.endpoints += 1;
                    continue;
                }
                let Some(name) = child(&[host.as_bytes()], owner) else {
                    self.names += 1;
                    continue;
                };
                seen.insert((address, host));
                if addresses.insert(address) {
                    self.records
                        .push(address_record(owner.clone(), ttl, address));
                }
                self.records
                    .push(address_record(name.clone(), ttl, address));
                for (port_name, protocol, number) in &slice.ports {
                    self.srv(srv, owner, (port_name, *protocol, number.get()), &name, 1);
                }
                if pointers {
                    self.pointers.push((address, name, true));
                }
                if self.is_over(settings) {
                    return;
                }
            }
        }
    }

    /// Whether the records, the PTR targets and the SRV records so far pass `bounds.records_per_service`.
    fn is_over(&self, settings: &Settings) -> bool {
        self.records.len() + self.pointers.len() + self.srv_records
            > settings.bounds.records_per_service
    }

    /// The SRV record of `port`, its name, protocol and number, at `target` of `entries` addresses, to `srv`
    /// (§2.3.2, §2.4.2).
    fn srv(
        &mut self,
        srv: &mut SrvSets,
        owner: &Name<'static>,
        (name, protocol, number): (&Label, Protocol, u16),
        target: &Name<'static>,
        entries: usize,
    ) {
        let port = format!("_{name}");
        let protocol: &[u8] = match protocol {
            Protocol::Tcp => b"_tcp",
            Protocol::Udp => b"_udp",
            Protocol::Sctp => b"_sctp",
        };
        match child(&[port.as_bytes(), protocol], owner) {
            Some(at) => {
                let set = srv.entry(at).or_default();
                self.srv_records += usize::from(set.records.insert((number, target.clone())));
                set.entries += entries;
            }
            None => self.names += 1,
        }
    }
}

/// The names of a cluster domain's apex (D221): `ns.dns.<zone>`, `hostmaster.<zone>` and `dns-version.<zone>`;
/// `None` when one passes 255 bytes. [`Settings::validate`] refuses such a zone, so that no build fails for it.
pub(crate) fn apex_names(zone: &Name<'_>) -> Option<(Name<'static>, Name<'static>, Name<'static>)> {
    Some((
        child(&[b"ns", b"dns"], zone)?,
        child(&[b"hostmaster"], zone)?,
        child(&[b"dns-version"], zone)?,
    ))
}

/// `labels` prepended to `parent`; `None` when a label or the name is too long.
fn child(labels: &[&[u8]], parent: &Name<'_>) -> Option<Name<'static>> {
    Name::from_labels(labels.iter().copied().chain(parent.labels())).ok()
}

/// An endpoint's name when it has no hostname: its address, `.` and `:` written `-`, and `0` after a trailing `-`
/// (§2.1 leaves it to the server; `CoreDNS` `endpointHostname`, `kubernetes.go`).
fn dashed(address: IpAddr) -> String {
    let mut host = address.to_string().replace(['.', ':'], "-");
    if host.ends_with('-') {
        host.push('0');
    }
    host
}

/// The A or AAAA record of `address`.
fn address_record(owner: Name<'static>, ttl: Ttl, address: IpAddr) -> Record<'static> {
    let data = match address {
        IpAddr::V4(v4) => RData::A(v4),
        IpAddr::V6(v6) => RData::Aaaa(v6),
    };
    Record::new(owner, Class::IN, ttl, &data)
}

/// The SOA and NS of `apex` (D221: `CoreDNS`'s `SOA`): its name server `ns.dns.<zone>`, its mailbox
/// `hostmaster.<zone>`, a reverse zone's those of the cluster domain.
fn soa_ns(
    apex: &Name<'static>,
    ns: &Name<'static>,
    mailbox: &Name<'static>,
    serial: Serial,
    ttl: Ttl,
) -> Vec<Record<'static>> {
    let soa = Soa {
        mname: ns.clone(),
        rname: mailbox.clone(),
        serial: serial.get(),
        refresh: REFRESH,
        retry: RETRY,
        expire: EXPIRE,
        minimum: ttl.get(),
    };
    let soa_ttl = Ttl::from_wire(ttl.get().min(MAX_SOA_TTL));
    vec![
        Record::new(apex.clone(), Class::IN, soa_ttl, &RData::Soa(soa)),
        Record::new(apex.clone(), Class::IN, ttl, &RData::Ns(ns.clone())),
    ]
}
