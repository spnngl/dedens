//! The authoritative stage (D208): the zones this server is the authority for, each answered from its
//! [`Zone`] (D206), with its access lists (D211), and those it holds no version of (D215).

use std::cmp::Ordering;
use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use dedens_proto::edns::InfoCode;
use dedens_proto::rdata::RData;
use dedens_proto::{
    Class, MAX_NAME_LEN, Message, Name, Query, Question, Rcode, Record, RecordType, Serial,
    Transport, Ttl,
};
use dedens_zone::{End, Zone};

use crate::Step;
use crate::cluster::{Cluster, Said};
use crate::metrics::Answers;
use crate::pipeline::VerifiedKey;
use crate::reply::Client;
use crate::transfer::{History, Transfer};
use crate::zone_access::{Action, ZoneAccess};

/// The zones a server is the authority for, found by the longest apex a name is at or below (RFC 1034 §4.3.2
/// step 2). Each is shared: a reload keeps the zones whose files did not change, and swaps in the others whole
/// (D204, D208).
#[derive(Clone)]
pub struct Authoritative {
    /// Sorted by apex in canonical order (RFC 4034 §6.1), no apex twice.
    zones: Box<[Arc<Zone>]>,
    /// The access lists of the zone at the same index of `zones`.
    access: Box<[ZoneAccess]>,
    /// The apexes of the zones the server is the authority for without a version to answer from, sorted as
    /// `zones`, none of theirs: a secondary zone not transferred yet or expired (D215), a Kubernetes zone not built
    /// yet (D227).
    unavailable: Box<[Name<'static>]>,
    /// The access lists of the apex at the same index of `unavailable`: a NOTIFY for such a zone is what brings it
    /// its first version (D215).
    unavailable_access: Box<[ZoneAccess]>,
    /// The EDE the SERVFAIL of the apex at the same index of `unavailable` carries: why it has no version.
    unavailable_why: Box<[InfoCode]>,
    /// The changes that led to the zone at the same index of `zones`, IXFR's answers (D214).
    histories: Box<[History]>,
    /// The cluster whose domain is the apex of the zone at the same index of `zones`, if any: its pod and namespace
    /// names (D224). None but for a Kubernetes zone.
    clusters: Box<[Option<Arc<Cluster>>]>,
    answers: Answers,
}

/// What holds a name, with its access lists (D211).
#[derive(Debug)]
pub enum Authority<'a> {
    /// A zone that answers it.
    Zone(&'a Arc<Zone>, &'a ZoneAccess),
    /// A zone without a version (D215): a query is answered SERVFAIL, and so is a transfer (AXFR, IXFR) from a client
    /// its `transfer` list permits, one it does not being refused first, as Knot checks the zone, then the client,
    /// then the contents (`NS_NEED_ZONE`, `NS_NEED_AUTH`, `NS_NEED_ZONE_CONTENTS`); an UPDATE is refused, as for
    /// every secondary; a NOTIFY goes through its lists, to start a refresh (D217).
    Unavailable(&'a ZoneAccess),
}

/// What holds a name: the index of a zone in `zones`, or of a zone without a version in `unavailable`.
#[derive(Debug, Clone, Copy)]
enum Held {
    Zone(usize),
    Unavailable(usize),
}

/// A cluster ([`Authoritative::with_cluster`]) that cannot be a zone's: its names would answer wrongly.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ClusterError {
    /// No zone of the stage has the apex: the cluster's names would be silently off.
    #[error("no zone `{0}` to be the domain of a cluster")]
    NoZone(Name<'static>),
    /// The zone is signed: the cluster's answers carry no signatures and prove no denial, so a validating resolver
    /// would find them bogus (RFC 4035 §5) (D224).
    #[error("zone `{0}` is signed: a cluster's names cannot be")]
    Signed(Name<'static>),
}

/// Two zones of [`Authoritative::new`] have the same apex: which answers would be a guess.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("zone `{0}` is given twice")]
pub struct Duplicate(pub Name<'static>);

impl Authoritative {
    /// The stage answering from `zones`.
    ///
    /// # Errors
    ///
    /// [`Duplicate`] when two zones have the same apex, whatever their class.
    pub fn new(zones: impl IntoIterator<Item = Arc<Zone>>) -> Result<Self, Duplicate> {
        Self::guarded(zones.into_iter().map(|zone| (zone, ZoneAccess::default())))
    }

    /// The stage answering from `zones`, each with its access lists: what it permits of transfers, NOTIFY and
    /// UPDATE (D211). [`Authoritative::new`] permits nothing.
    ///
    /// # Errors
    ///
    /// [`Duplicate`] when two zones have the same apex, whatever their class.
    pub fn guarded(
        zones: impl IntoIterator<Item = (Arc<Zone>, ZoneAccess)>,
    ) -> Result<Self, Duplicate> {
        let mut zones: Vec<_> = zones.into_iter().collect();
        zones.sort_by(|(a, _), (b, _)| a.apex().cmp(b.apex()));
        if let Some(pair) = zones
            .windows(2)
            .find(|pair| pair[0].0.apex() == pair[1].0.apex())
        {
            return Err(Duplicate(pair[0].0.apex().clone()));
        }
        let (zones, access): (Vec<_>, Vec<_>) = zones.into_iter().unzip();
        Ok(Self {
            histories: vec![History::default(); zones.len()].into(),
            clusters: vec![None; zones.len()].into(),
            zones: zones.into(),
            access: access.into(),
            unavailable: Box::default(),
            unavailable_access: Box::default(),
            unavailable_why: Box::default(),
            answers: Answers::new(),
        })
    }

    /// The stage with `apexes`, each with its access lists, the zones of class IN it is the authority for but holds
    /// no version of: a name whose
    /// longest apex is one of them is answered SERVFAIL with EDE 24, Invalid Data (RFC 8914 §4.25: "its most recent
    /// zone being too old or having expired"), as Knot answers a zone without contents (`NS_NEED_ZONE_CONTENTS`,
    /// `nameserver/internet.h`) and NSD one configured but not loaded (`query.c`, `answer_lookup_zone`) (D215). The
    /// name is never passed on: no other stage knows the zone better.
    ///
    /// # Errors
    ///
    /// [`Duplicate`] when an apex is given twice, or is that of a zone of the stage.
    pub fn with_unavailable(
        self,
        apexes: impl IntoIterator<Item = (Name<'static>, ZoneAccess)>,
    ) -> Result<Self, Duplicate> {
        self.without_version(apexes, InfoCode::INVALID_DATA)
    }

    /// The stage with `apexes` too, as [`with_unavailable`](Self::with_unavailable)'s but zones not built yet: a
    /// Kubernetes zone before its first version (D227), answered SERVFAIL with EDE 14, Not Ready (RFC 8914 §4.15:
    /// "the server is unable to answer the query, as it was not fully functional when the query was received"), as
    /// `CoreDNS` answers SERVFAIL before its first sync (`plugin/kubernetes/kubernetes.go`, `Records`).
    ///
    /// # Errors
    ///
    /// [`Duplicate`] when an apex is given twice, or is that of a zone of the stage or of an apex without a version.
    pub fn with_not_ready(
        self,
        apexes: impl IntoIterator<Item = (Name<'static>, ZoneAccess)>,
    ) -> Result<Self, Duplicate> {
        self.without_version(apexes, InfoCode::NOT_READY)
    }

    /// The stage with `apexes` too, without a version, their SERVFAIL carrying `why`.
    fn without_version(
        mut self,
        apexes: impl IntoIterator<Item = (Name<'static>, ZoneAccess)>,
        why: InfoCode,
    ) -> Result<Self, Duplicate> {
        let held = (self.unavailable.iter().cloned())
            .zip(self.unavailable_access.iter().cloned())
            .zip(self.unavailable_why.iter().copied());
        let mut apexes: Vec<_> = (apexes.into_iter().map(|zone| (zone, why)))
            .chain(held)
            .collect();
        apexes.sort_by(|((a, _), _), ((b, _), _)| a.cmp(b));
        if let Some(pair) = (apexes.windows(2)).find(|pair| pair[0].0.0 == pair[1].0.0) {
            return Err(Duplicate(pair[0].0.0.clone()));
        }
        if let Some(((apex, _), _)) = apexes.iter().find(|((apex, _), _)| {
            self.zones
                .binary_search_by(|zone| zone.apex().cmp(apex))
                .is_ok()
        }) {
            return Err(Duplicate(apex.clone()));
        }
        let (zones, why): (Vec<_>, Vec<_>) = apexes.into_iter().unzip();
        let (apexes, access): (Vec<_>, Vec<_>) = zones.into_iter().unzip();
        self.unavailable = apexes.into();
        self.unavailable_access = access.into();
        self.unavailable_why = why.into();
        Ok(self)
    }

    /// The apexes of the zones without a version, sorted in canonical order.
    #[must_use]
    pub fn unavailable(&self) -> &[Name<'static>] {
        &self.unavailable
    }

    /// The same stage, the zone of apex `apex` with `history`, the changes that led to its version, IXFR's answers
    /// (D214); unchanged when no zone has that apex. A history that does not end at the zone's serial answers
    /// nothing.
    #[must_use]
    pub fn with_history(mut self, apex: &Name<'_>, history: History) -> Self {
        if let Some(index) = self.apex(apex) {
            self.histories[index] = history;
        }
        self
    }

    /// The same stage, the zone of apex `apex` the domain of `cluster`, whose pod and namespace names it answers
    /// before the zone (D224). A cluster given again for an apex replaces the one before.
    ///
    /// # Errors
    ///
    /// [`ClusterError::NoZone`] when no zone has that apex, [`ClusterError::Signed`] when the zone is signed.
    pub fn with_cluster(
        mut self,
        apex: &Name<'_>,
        cluster: Arc<Cluster>,
    ) -> Result<Self, ClusterError> {
        let index = self
            .apex(apex)
            .ok_or_else(|| ClusterError::NoZone(apex.clone().into_owned()))?;
        if self.zones[index].is_signed() {
            return Err(ClusterError::Signed(self.zones[index].apex().clone()));
        }
        self.clusters[index] = Some(cluster);
        Ok(self)
    }

    /// The index in `zones` of the zone of apex `apex`.
    fn apex(&self, apex: &Name<'_>) -> Option<usize> {
        self.index(apex)
            .filter(|&index| self.zones[index].apex() == apex)
    }

    /// The zones, sorted by apex in canonical order.
    #[must_use]
    pub fn zones(&self) -> &[Arc<Zone>] {
        &self.zones
    }

    /// The zone whose apex is the longest `name` is at or below, if any. Allocates nothing; a binary search for
    /// each label `name` shares with the zone just before it in canonical order, at most.
    #[must_use]
    pub fn zone(&self, name: &Name<'_>) -> Option<&Arc<Zone>> {
        self.index(name).map(|index| &self.zones[index])
    }

    /// What holds `name` (the zone, or the zone without a version, whose apex is the longest it is at or below),
    /// with its access lists (D211): what a transfer, NOTIFY or UPDATE of the zone asks. Not DS-aware: the name is a
    /// request's zone, not a question's.
    #[must_use]
    pub fn access(&self, name: &Name<'_>) -> Option<Authority<'_>> {
        let mut buf = [0; MAX_NAME_LEN];
        Some(
            match self.holder(name.to_wire(&mut buf), name.label_count())? {
                Held::Zone(i) => Authority::Zone(&self.zones[i], &self.access[i]),
                Held::Unavailable(i) => Authority::Unavailable(&self.unavailable_access[i]),
            },
        )
    }

    /// Whether a zone, with or without a version, holds `name`: this stage is the authority for it.
    #[must_use]
    pub fn holds(&self, name: &Name<'_>) -> bool {
        self.access(name).is_some()
    }

    /// The index in `zones` of [`Authoritative::zone`] of `name`.
    fn index(&self, name: &Name<'_>) -> Option<usize> {
        let mut buf = [0; MAX_NAME_LEN];
        find(
            &self.zones,
            |zone| zone.apex(),
            name.to_wire(&mut buf),
            name.label_count(),
        )
    }

    /// What holds the name `wire`, uncompressed, of `count` labels: the zone or the unavailable apex that is the
    /// longest it is at or below.
    fn holder(&self, wire: &[u8], count: usize) -> Option<Held> {
        let zone = find(&self.zones, |zone| zone.apex(), wire, count);
        let unavailable = find(&self.unavailable, |apex| apex, wire, count);
        match (zone, unavailable) {
            (Some(zone), Some(i))
                if self.zones[zone].apex().label_count() > self.unavailable[i].label_count() =>
            {
                Some(Held::Zone(zone))
            }
            (_, Some(i)) => Some(Held::Unavailable(i)),
            (Some(zone), None) => Some(Held::Zone(zone)),
            (None, None) => None,
        }
    }

    /// What answers `question`: what holds its name, but for a DS, which the parent zone holds (RFC 4035
    /// §3.1.4.1): what holds the name's parent when there is one, else the name's own. Knot and NSD search the
    /// zone for a DS the same way (`process_query.c:186-201`, `query.c:1497-1535`).
    fn authority(&self, question: &Question<'_>) -> Option<Held> {
        let mut buf = [0; MAX_NAME_LEN];
        let wire = question.name.to_wire(&mut buf);
        let count = question.name.label_count();
        if question.qtype == RecordType::DS
            && count > 0
            && let Some(parent) = self.holder(skip_labels(wire, 1), count - 1)
        {
            return Some(parent);
        }
        self.holder(wire, count)
    }

    /// The reply to `client`, written into `out`, when a zone answers its question; `None` passes the query on.
    ///
    /// The zone answers, AA set (RFC 1034 §4.3.2), whatever RD says: a referral too, without AA, as Knot and NSD
    /// answer it; the name is never resolved from the zone's cut (D208). Only a name of another class than the
    /// zone's passes on: the zone refuses any other name it is not the authority for.
    pub(crate) fn reply(&self, client: &Client<'_>, out: &mut [u8]) -> Option<Step> {
        let question = client.question.as_ref()?;
        let at = match self.authority(question)? {
            Held::Zone(at) => at,
            Held::Unavailable(missing) => {
                if question.qclass != Class::IN && question.qclass != Class::ANY {
                    return None;
                }
                self.answers.unavailable();
                let why = self.unavailable_why[missing];
                return Some(
                    (client.reply(Message::default(), Rcode::SERVFAIL, Some(why), out))
                        .map_or(Step::Drop, Step::Reply),
                );
            }
        };
        let zone = &self.zones[at];
        if question.qclass != zone.class() && question.qclass != Class::ANY {
            return None;
        }
        let said = self.clusters[at].as_deref().map_or(Said::Zone, |cluster| {
            let depth = question.name.label_count() - zone.apex().label_count();
            cluster.said(&question.name, depth)
        });
        if !matches!(said, Said::Zone | Said::Exists) {
            return Some(self.synthesized(client, question, zone, said, out));
        }
        let answer = zone.answer(question);
        if said == Said::Exists
            && answer.chain.is_empty()
            && matches!(answer.end, End::NxDomain { .. })
        {
            return Some(self.synthesized(client, question, zone, Said::NoData, out));
        }
        self.answers.count(&answer.end);
        Some(
            client
                .zone(zone, &answer, out)
                .map_or(Step::Drop, Step::Reply),
        )
    }

    /// The answer of `zone`'s cluster, `said` neither [`Said::Zone`] nor [`Said::Exists`], to `client` (D224): AA, the
    /// address of a pod name when the question asks its type or ANY, its owner the name asked and its TTL the
    /// SOA's minimum, the zone's TTL (D221); else NODATA or NXDOMAIN with the SOA as a denial of the zone has it
    /// ([`Zone::denial_soa`], RFC 2308 §2.2, §3). Unsigned: a cluster's zone is (D221), as
    /// [`Authoritative::with_cluster`] checks.
    fn synthesized<'q>(
        &self,
        client: &Client<'q>,
        question: &Question<'q>,
        zone: &Zone,
        said: Said,
        out: &mut [u8],
    ) -> Step {
        self.answers.cluster();
        let mut message = Message::default();
        let rcode = if said == Said::NxDomain {
            Rcode::NXDOMAIN
        } else {
            Rcode::NOERROR
        };
        let minimum = Ttl::from_wire(zone.soa().minimum);
        let rdata = match (said, question.qtype) {
            (Said::Address(IpAddr::V4(v4)), RecordType::A | RecordType::ANY) => Some(RData::A(v4)),
            (Said::Address(IpAddr::V6(v6)), RecordType::AAAA | RecordType::ANY) => {
                Some(RData::Aaaa(v6))
            }
            _ => None,
        };
        if let Some(rdata) = rdata {
            let owner = question.name.clone();
            message
                .answer
                .push(Record::new(owner, zone.class(), minimum, &rdata));
        } else {
            message.authority.push(zone.denial_soa());
        }
        client
            .authoritative(message, rcode, out)
            .map_or(Step::Drop, Step::Reply)
    }
}

/// The index in `items`, sorted by `apex` in canonical order, of the one whose apex is the longest the name `wire`,
/// uncompressed, of `count` labels, is at or below. Allocates nothing; a binary search for each label the name
/// shares with the item just before it in canonical order, at most.
fn find<T>(
    items: &[T],
    apex: impl Fn(&T) -> &Name<'static>,
    wire: &[u8],
    count: usize,
) -> Option<usize> {
    let mut labels = count;
    let mut end = items.len();
    loop {
        // The suffix of `labels` labels of the name: names within an apex follow it in canonical order with no
        // other name between, so the item just before the suffix holds it, or the apex it shares with that item's
        // is the longest that can.
        let suffix = Name::from_uncompressed(skip_labels(wire, count - labels)).ok()?;
        end = items[..end].partition_point(|item| *apex(item) <= suffix);
        let before = apex(items[..end].last()?);
        if suffix.is_within(before) {
            return Some(end - 1);
        }
        labels = suffix.shared_labels(before);
    }
}

impl Authoritative {
    /// Whether the transfer list of the zone with `apex` permits `from`, its request signed with `key` if any: what a
    /// running transfer asks again for each message (D214). `None` when no zone has that apex. The class is not
    /// asked: a stage holds one zone per apex (D208), whose class the transfer's start checked.
    pub(crate) fn permits_transfer(
        &self,
        apex: &Name<'_>,
        from: IpAddr,
        key: Option<VerifiedKey<'_>>,
    ) -> Option<bool> {
        let index = self.apex(apex)?;
        Some(self.access[index].permits(Action::Transfer, from, key))
    }

    /// The answer to `query`, an AXFR or IXFR from `client` at `from`, when a zone has its name as apex and its
    /// class (RFC 5936 §2.2, RFC 1995 §3); `None` passes it on (D214).
    ///
    /// The zone's access list decides first: REFUSED with EDE 18 (Prohibited) to a client it does not permit (D211).
    /// A zone without a version (D215), of class IN, is answered after its list and the transport, SERVFAIL with EDE 24
    /// (Invalid Data), as Knot does (`NS_NEED_ZONE`, `NS_NEED_AUTH`, `NS_NEED_ZONE_CONTENTS`), or EDE 14 (Not Ready)
    /// for one not built yet (D227).
    /// Over TCP and TLS the transfer is a [`Step::Transfer`]. An IXFR from a client whose serial is not behind
    /// the zone's, or over UDP, gets the SOA alone (RFC 1995 §2, §4; Knot's `ixfr_process_query`, BIND's
    /// `xfrout.c`); the changes since the client's serial, condensed (§6), when the history has them, else the
    /// zone whole; a serial that cannot be ordered with the zone's (RFC 1982 §3.2) counts as behind. An IXFR without
    /// the client's SOA for the zone in its authority section is FORMERR (§3). An AXFR over UDP
    /// (RFC 5936 §4.2), and either over a transport other than TCP and TLS (RFC 9103 §7.8, D214), is REFUSED
    /// with EDE 21 (Not Supported).
    pub(crate) fn transfer(
        &self,
        query: &Query<'_>,
        client: &Client<'_>,
        from: IpAddr,
        out: &mut [u8],
    ) -> Option<Step> {
        let question = client.question.as_ref()?;
        let (held, access) = self.exact(question)?;
        let replied = |len: Option<usize>| Some(len.map_or(Step::Drop, Step::Reply));
        let ixfr = question.qtype == RecordType::IXFR;
        let stream = matches!(client.transport, Transport::Tcp | Transport::Tls);
        let carried = stream || ixfr && client.transport == Transport::Udp;
        let refusal = if !access.permits(Action::Transfer, from, client.key()) {
            Some(InfoCode::PROHIBITED)
        } else if !carried {
            Some(InfoCode::NOT_SUPPORTED)
        } else {
            None
        };
        if let Some(error) = refusal {
            self.answers.refused(ixfr);
            return replied(client.reply(Message::default(), Rcode::REFUSED, Some(error), out));
        }
        let index = match held {
            Held::Zone(index) => index,
            Held::Unavailable(missing) => {
                self.answers.unavailable();
                let why = self.unavailable_why[missing];
                return replied(client.reply(Message::default(), Rcode::SERVFAIL, Some(why), out));
            }
        };
        let zone = &self.zones[index];
        let changes = if ixfr {
            let Some(serial) = client_serial(query, &question.name) else {
                return replied(client.reply(Message::default(), Rcode::FORMERR, None, out));
            };
            let current = Serial::new(zone.soa().serial);
            // A serial RFC 1982 cannot order with the zone's (2^31 apart) is not ahead of it: the client is
            // taken to be behind, and gets the zone whole (Knot's and NSD's answer).
            let behind =
                serial != current && serial.partial_cmp(&current) != Some(Ordering::Greater);
            if !stream || !behind {
                let message = Message {
                    answer: vec![zone.soa_record()],
                    ..Message::default()
                };
                return replied(client.authoritative(message, Rcode::NOERROR, out));
            }
            self.histories[index].since(serial, current)
        } else {
            None
        };
        let request = (client.header, question.clone().into_owned());
        let transfer = Transfer::new(Arc::clone(zone), changes, from, request, client.opt(None));
        Some(Step::Transfer(Box::new(transfer)))
    }

    /// The answer to a NOTIFY from `client` at `from` (RFC 1996 §3, D217) when a zone, with a version or without
    /// one, has its question's name as apex and its class; `None` passes it on. As Knot checks it
    /// (`src/knot/nameserver/notify.c`, `notify_process_query`): the zone's `notify` list first, REFUSED with EDE 18
    /// (Prohibited) to a client it does not permit, as NSD answers (`query.c`, `answer_notify`) and a transfer is
    /// (D211); then the question's type, FORMERR unless SOA (§3.7). Else NOERROR with AA, the question copied and
    /// no record (§4.7): a [`Step::Notify`], which asks the server for a refresh of the zone from `from`.
    pub(crate) fn notify(&self, client: &Client<'_>, from: IpAddr, out: &mut [u8]) -> Option<Step> {
        let question = client.question.as_ref()?;
        let (_, access) = self.exact(question)?;
        let replied = |len: Option<usize>| Some(len.map_or(Step::Drop, Step::Reply));
        if !access.permits(Action::Notify, from, client.key()) {
            self.answers.notify_refused();
            return replied(client.reply(
                Message::default(),
                Rcode::REFUSED,
                Some(InfoCode::PROHIBITED),
                out,
            ));
        }
        if question.qtype != RecordType::SOA {
            return replied(client.reply(Message::default(), Rcode::FORMERR, None, out));
        }
        self.answers.notify_accepted();
        let notified = Notified::new(question.name.clone().into_owned(), from);
        let len = client.authoritative(Message::default(), Rcode::NOERROR, out);
        Some(len.map_or(Step::Drop, |len| Step::Notify(len, Box::new(notified))))
    }

    /// The zone whose apex and class are those of `question`, with its access lists: one of `zones`, or one without
    /// a version (a zone of class IN, D215); `None` when no zone is the question's.
    fn exact(&self, question: &Question<'_>) -> Option<(Held, &ZoneAccess)> {
        if let Some(index) = (self.apex(&question.name))
            .filter(|&index| self.zones[index].class() == question.qclass)
        {
            return Some((Held::Zone(index), &self.access[index]));
        }
        let missing = (self.unavailable)
            .binary_search_by(|apex| apex.cmp(&question.name))
            .ok()
            .filter(|_| question.qclass == Class::IN)?;
        Some((
            Held::Unavailable(missing),
            &self.unavailable_access[missing],
        ))
    }
}

/// A NOTIFY the authoritative stage answered (RFC 1996 §3.11, D217): the server asks the primaries of the zone
/// `apex` for its SOA, `from` first, when it is one of them; a zone it is not the secondary of takes no refresh.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct Notified {
    apex: Name<'static>,
    from: IpAddr,
}

impl Notified {
    /// A NOTIFY for the zone of apex `apex` from `from`, as the pipeline takes one.
    pub const fn new(apex: Name<'static>, from: IpAddr) -> Self {
        Self { apex, from }
    }

    /// The apex of the zone notified.
    #[must_use]
    pub const fn apex(&self) -> &Name<'static> {
        &self.apex
    }

    /// The address the NOTIFY came from.
    #[must_use]
    pub const fn from(&self) -> IpAddr {
        self.from
    }
}

/// The serial of the client's SOA in the authority section of `query`, an IXFR of `zone` (RFC 1995 §3). A SOA
/// owned by another name is none: Knot's `ixfr_query_check` refuses it too.
fn client_serial(query: &Query<'_>, zone: &Name<'_>) -> Option<Serial> {
    let decoded = Message::decode(query.wire()).ok()?;
    decoded
        .message
        .authority
        .iter()
        .find_map(|record| match record.data() {
            RData::Soa(soa) if record.name == *zone => Some(Serial::new(soa.serial)),
            _ => None,
        })
}

/// `wire`, an uncompressed name, past its first `count` labels.
fn skip_labels(wire: &[u8], count: usize) -> &[u8] {
    let mut at = 0;
    for _ in 0..count {
        at += 1 + usize::from(wire[at]);
    }
    &wire[at..]
}

impl fmt::Debug for Authoritative {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Authoritative")
            .field(
                "zones",
                &self
                    .zones
                    .iter()
                    .map(|zone| zone.apex())
                    .collect::<Vec<_>>(),
            )
            .field("unavailable", &self.unavailable)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use dedens_proto::Ttl;
    use dedens_zone::{Limits, Source};

    use super::*;

    /// The zone of RFC 1035 §5.3 with `apex` as its origin, whatever it names: only the apex matters here.
    fn zone(apex: &str) -> Arc<Zone> {
        let text = std::fs::read(dedens_testkit::path("zones/rfc1035_isi.zone")).expect("the file");
        let source = Source {
            name: apex,
            text: &text,
            default_ttl: Some(Ttl::from_wire(3600)),
        };
        let mut include = |_: &str| {
            std::fs::read(dedens_testkit::path("zones/rfc1035_isi_mailboxes.zone"))
                .map_err(|e| e.to_string())
        };
        let origin = apex.parse().expect("a name");
        let loaded = Zone::load(origin, source, &mut include, &Limits::default());
        Arc::new(loaded.expect("a zone").zone)
    }

    fn found(stage: &Authoritative, name: &str) -> Option<String> {
        stage
            .zone(&name.parse().expect("a name"))
            .map(|zone| zone.apex().to_string())
    }

    #[test]
    fn the_longest_apex_answers() {
        let stage =
            Authoritative::new(["example.", "a.example.", "b.c.example.", "org.", "."].map(zone))
                .expect("no apex twice");
        let cases = [
            ("example.", "example."),
            ("www.example.", "example."),
            ("x.a.example.", "a.example."),
            ("A.EXAMPLE.", "a.example."),
            // `c.example` is no apex: the walk goes back up past `b.c.example`.
            ("z.c.example.", "example."),
            ("x.b.c.example.", "b.c.example."),
            ("zz.example.", "example."),
            ("net.", "."),
            ("www.org.", "org."),
        ];
        for (name, apex) in cases {
            assert_eq!(found(&stage, name).as_deref(), Some(apex), "{name}");
        }
        let sorted: Vec<_> = (stage.zones().iter())
            .map(|zone| zone.apex().to_string())
            .collect();
        assert_eq!(
            sorted,
            [".", "example.", "a.example.", "b.c.example.", "org."]
        );
    }

    #[test]
    fn a_name_outside_the_zones_has_none() {
        let stage =
            Authoritative::new(["example.", "b.c.example."].map(zone)).expect("no apex twice");
        for name in [".", "org.", "c.example.org.", "a.example.org."] {
            assert_eq!(found(&stage, name), None, "{name}");
        }
        assert_eq!(
            found(&Authoritative::new([]).expect("none"), "example."),
            None
        );
    }

    #[test]
    fn an_apex_given_twice_is_an_error() {
        let error = Authoritative::new(["example.", "EXAMPLE."].map(zone)).expect_err("twice");
        assert_eq!(error.to_string(), "zone `example.` is given twice");
        let stage = Authoritative::new(["example."].map(zone)).expect("one zone");
        let names = |names: [&str; 2]| names.map(|name| name.parse().expect("a name"));
        let error = (stage
            .clone()
            .with_unavailable(open(names(["a.example.", "A.EXAMPLE."]))))
        .expect_err("twice");
        assert_eq!(error.to_string(), "zone `a.example.` is given twice");
        let error =
            (stage.with_unavailable(open(names(["org.", "Example."])))).expect_err("a zone");
        assert_eq!(error.to_string(), "zone `Example.` is given twice");
    }

    /// `apexes` with no access list.
    fn open(apexes: [Name<'static>; 2]) -> [(Name<'static>, ZoneAccess); 2] {
        apexes.map(|apex| (apex, ZoneAccess::default()))
    }

    /// What holds `name`: the apex of its zone, or `!` and the unavailable apex.
    fn held(stage: &Authoritative, name: &str, qtype: RecordType) -> Option<String> {
        let question = Question::new(name.parse().expect("a name"), qtype);
        stage.authority(&question).map(|held| match held {
            Held::Zone(at) => stage.zones[at].apex().to_string(),
            Held::Unavailable(_) => "unavailable".to_owned(),
        })
    }

    #[test]
    fn an_unavailable_zone_holds_its_names_by_the_longest_apex() {
        let stage = Authoritative::new(["example.", "b.a.example."].map(zone))
            .and_then(|stage| {
                stage.with_unavailable(open(
                    ["a.example.", "org."].map(|n| n.parse().expect("a name")),
                ))
            })
            .expect("no apex twice");
        let cases = [
            ("example.", RecordType::A, Some("example.")),
            ("a.example.", RecordType::A, Some("unavailable")),
            ("x.a.example.", RecordType::A, Some("unavailable")),
            ("b.a.example.", RecordType::A, Some("b.a.example.")),
            ("x.b.a.example.", RecordType::A, Some("b.a.example.")),
            // The DS of the unavailable zone is its parent's; that of the child below it, its own.
            ("a.example.", RecordType::DS, Some("example.")),
            ("b.a.example.", RecordType::DS, Some("unavailable")),
            ("www.org.", RecordType::A, Some("unavailable")),
            ("net.", RecordType::A, None),
        ];
        for (name, qtype, holder) in cases {
            assert_eq!(
                held(&stage, name, qtype).as_deref(),
                holder,
                "{name} {qtype}"
            );
        }
        assert_eq!(
            stage
                .unavailable()
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["a.example.", "org."]
        );
        // The zones of the stage are those it answers from.
        assert_eq!(found(&stage, "x.a.example.").as_deref(), Some("example."));
    }
}
