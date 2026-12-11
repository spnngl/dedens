//! The names of a zone and the `RRset`s at them (D204).

use std::sync::Arc;

use dedens_proto::rdata::RData;
use dedens_proto::{Name, RecordType, Ttl, WireRdata};

use crate::denial::Links;

/// The records of one type at one name: one TTL (RFC 2181 §5.2) and distinct RDATA, in the order of the text.
///
/// Two are equal when they have the same TTL and the same RDATA in any order: an `RRset` is a set (RFC 2181 §5),
/// so a zone changed by a [`Changeset`](crate::Changeset) equals the zone loaded from the text of its result.
#[derive(Debug, Clone)]
pub struct RrSet {
    pub(crate) ttl: Ttl,
    /// Never empty.
    pub(crate) rdatas: Vec<WireRdata<'static>>,
}

impl PartialEq for RrSet {
    fn eq(&self, other: &Self) -> bool {
        // RDATA is distinct within a set, so equal lengths and one containing the other make the sets equal.
        self.ttl == other.ttl
            && self.rdatas.len() == other.rdatas.len()
            && self.rdatas.iter().all(|r| other.rdatas.contains(r))
    }
}

impl RrSet {
    /// The TTL of every record.
    #[must_use]
    pub const fn ttl(&self) -> Ttl {
        self.ttl
    }

    /// The RDATA of each record, encoded; at least one.
    #[must_use]
    pub fn rdatas(&self) -> &[WireRdata<'static>] {
        &self.rdatas
    }
}

/// What a name is to the answers of its zone, from where the zone is cut (RFC 1034 §4.2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The zone is the authority for the name: its records are answers.
    Authoritative,
    /// A delegation point below the apex: its NS `RRset` refers to the child zone, which holds the rest of its
    /// data (RFC 1034 §4.2.1); records of other types here are glue or DS (RFC 4035 §2.4).
    Delegation,
    /// Below a delegation point or a DNAME owner: kept as written, never answered from (RFC 1034 §4.2.1, RFC 6672
    /// §2.4). Below a delegation, an address is glue (RFC 9471 §2).
    Occluded {
        /// The cut: the position, in [`Zone::nodes`](crate::Zone::nodes), of the first delegation point or DNAME
        /// owner above the name, which has no cut above it. A lookup finds the cut with no walk (D206).
        cut: usize,
    },
    /// No record here; a name below it has one (RFC 4592 §2.2.2, RFC 8020).
    EmptyNonTerminal,
}

/// The host an NS, MX or SRV record points to, for whom an address is wanted: the name server, mail exchange or
/// service host.
pub(crate) fn host_of<'a>(rdata: &'a WireRdata<'_>) -> Option<Name<'a>> {
    match rdata.data() {
        RData::Ns(name) => Some(name),
        RData::Mx(mx) => Some(mx.exchange),
        RData::Srv(srv) => Some(srv.target),
        _ => None,
    }
}

/// A host an NS, MX or SRV record names whose addresses an answer carries (D206): found when the zone is built, so
/// an answer neither looks the host up nor reads the RDATA but for the rare host written in another case. Twelve
/// bytes of positions, which [`Limits::names`](crate::Limits::names) and
/// [`Limits::records_per_rrset`](crate::Limits::records_per_rrset) keep in range.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Host {
    /// The type of the `RRset` that names the host: NS, MX or SRV.
    pub(crate) rtype: RecordType,
    /// The position of the host's node in [`Zone::nodes`](crate::Zone::nodes), which has an A or AAAA `RRset`.
    pub(crate) node: u32,
    /// The position of the record that names the host in the `RRset` of `rtype`: the first when two name it.
    pub(crate) rdata: u32,
    /// Whether the name in that record differs from the node's name in case: it is then the owner of the addresses
    /// in the answer, read from the RDATA (RFC 1034 §4.3.2 step 6 gives the host as written, D7); when it does not,
    /// the node's name is, which spares the read.
    pub(crate) written: bool,
    /// Whether the host is at or below the owner of the record: a name server of a delegation in the delegated
    /// domain, whose addresses are the glue a referral requires (RFC 9471 §2).
    pub(crate) below: bool,
}

/// The hosts of a node, by the type of the `RRset` that names them (NS, MX or SRV) and then in the order of its
/// records: those that have addresses to give. None, with nothing allocated, for a node without such hosts; shared
/// by the copies of the node, as its `RRset`s are (D231).
pub(crate) type Hosts = Option<Arc<[Host]>>;

/// A name of the zone: its `RRset`s, and what the name is to answers.
///
/// The signatures are kept apart, by the type they cover: they never count among the types a name holds
/// (RFC 2181 §10.1).
///
/// Two are equal when what they hold is: their hosts are left out, found from the zone's data and in the order of
/// RDATA that [`RrSet`] equality does not look at.
#[derive(Debug, Clone)]
pub struct Node {
    pub(crate) kind: Kind,
    pub(crate) wildcard: bool,
    pub(crate) dname: bool,
    pub(crate) proof_only: bool,
    /// The NSEC3 records of the name and of its wildcard, found at load (D209).
    pub(crate) nsec3: Links,
    /// By type; shared by the copies of the node, so that a version made from the last copies a node for a count
    /// (D231).
    pub(crate) rrsets: Arc<[(RecordType, RrSet)]>,
    /// By the type covered.
    pub(crate) signatures: Vec<(RecordType, RrSet)>,
    pub(crate) hosts: Hosts,
}

// A field added to `Node` is paid by every node of every version (D231): its size is held.
#[cfg(target_pointer_width = "64")]
const _: () = assert!(size_of::<Node>() == 88);

impl PartialEq for Node {
    fn eq(&self, other: &Self) -> bool {
        // Every field is named, so one added later fails to compile until it is decided whether it counts.
        let Self {
            kind,
            wildcard,
            dname,
            proof_only,
            nsec3,
            rrsets,
            signatures,
            hosts: _,
        } = self;
        *kind == other.kind
            && *wildcard == other.wildcard
            && *dname == other.dname
            && *proof_only == other.proof_only
            && *nsec3 == other.nsec3
            && *rrsets == other.rrsets
            && *signatures == other.signatures
    }
}

impl Node {
    /// What the name is to answers.
    #[must_use]
    pub const fn kind(&self) -> Kind {
        self.kind
    }

    /// Whether the owner is a wildcard: its first label is `*` (RFC 4592 §2.1.1).
    #[must_use]
    pub const fn is_wildcard(&self) -> bool {
        self.wildcard
    }

    /// Whether a DNAME `RRset` is here (RFC 6672 §2.4).
    #[must_use]
    pub const fn is_dname_owner(&self) -> bool {
        self.dname
    }

    /// Whether the name is there for the proofs of non-existence only: it holds NSEC3 records and nothing else, and
    /// no node is below it. A server acts as if such a name did not exist (RFC 5155 §7.2.8), so no answer has it as
    /// a name, nor as a closest encloser. One with a node below it exists, as an empty non-terminal.
    #[must_use]
    pub const fn is_proof_only(&self) -> bool {
        self.proof_only
    }

    /// The `RRset`s by type, signatures left out.
    pub fn rrsets(&self) -> impl ExactSizeIterator<Item = (RecordType, &RrSet)> {
        self.rrsets.iter().map(|(t, set)| (*t, set))
    }

    /// The `RRset` of `rtype`.
    #[must_use]
    pub fn rrset(&self, rtype: RecordType) -> Option<&RrSet> {
        let at = self.rrsets.binary_search_by_key(&rtype, |(t, _)| *t).ok()?;
        self.rrsets.get(at).map(|(_, set)| set)
    }

    /// The hosts of the `RRset` of `rtype` whose addresses an answer carries: none but for NS, MX and SRV.
    ///
    /// A slice, as the hosts of one type are together (`Builder::finish` writes them `RRset` by `RRset`), so that the
    /// answer walks plain memory.
    pub(crate) fn hosts(&self, rtype: RecordType) -> &[Host] {
        let all: &[Host] = self.hosts.as_deref().unwrap_or_default();
        let Some(start) = all.iter().position(|host| host.rtype == rtype) else {
            return &[];
        };
        let run = &all[start..];
        let len = run.iter().take_while(|host| host.rtype == rtype).count();
        &run[..len]
    }

    /// Every signature `RRset`, by the type it covers.
    pub fn signature_sets(&self) -> impl Iterator<Item = &RrSet> {
        self.signatures.iter().map(|(_, set)| set)
    }

    /// The signatures over the `RRset` of `covered`.
    #[must_use]
    pub fn signatures(&self, covered: RecordType) -> Option<&RrSet> {
        let at = self
            .signatures
            .binary_search_by_key(&covered, |(t, _)| *t)
            .ok()?;
        self.signatures.get(at).map(|(_, set)| set)
    }
}
