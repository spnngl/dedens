//! The bounds of a load (D204).

/// What a load of a zone accepts: a zone is held in memory whole, and its text is outside data.
///
/// A record past a bound is an error, [`ErrorKind::Limit`](crate::ErrorKind::Limit), and the load goes on to report
/// the rest. Each field says what it bounds, why, and what Knot, NSD and BIND do; `tests/limits.rs`
/// reaches each.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Records in the zone, once duplicates are merged: 16 777 216 (2²⁴). Memory is what the zone costs per record
    /// (`docs/benchmarks.md`), so a bound has to exist; none of the three has one by default (BIND's `max-records`
    /// is 0, unlimited, `bin/include/defaultconfig.h`; Knot's and NSD's loaders, `zonefile.c` and `zonec_accept` in
    /// `zonec.c`, read until the file ends).
    pub records: usize,
    /// Names in the zone, those with records and the empty non-terminals between them: 16 777 216, as `records`:
    /// every name holds a record or sits above one, and a name costs a node. A larger value counts as 2³² − 1 (D206).
    pub names: usize,
    /// Records in one `RRset`: 100, BIND's `max-records-per-type` (`bin/include/defaultconfig.h`). Knot and NSD
    /// have no such bound; a larger one cannot be sent whole in most responses anyway (RFC 2181 §9). A larger value
    /// counts as 2³² − 1 (D206).
    pub records_per_rrset: usize,
    /// `RRset`s at one name, signatures counted by the type they cover: 100, BIND's `max-types-per-name`
    /// (`bin/include/defaultconfig.h`). The types in use number about a hundred; a name holding more is an attack
    /// on the lookups that walk its `RRset`s.
    pub rrsets_per_name: usize,
    /// Bytes of RDATA in the zone: 1 GiB (2³⁰). Records bound the count; a record holds up to 65 535 bytes (RFC 1035
    /// §3.2.1), so a zone of the most records of the largest size would not fit any memory. No other loader bounds
    /// it.
    pub rdata_bytes: usize,
    /// Depth of `$INCLUDE`: 8. A file including itself would otherwise nest until the stack ends. Knot's scanner
    /// (`src/libzscanner/scanner_body.rl`, `ZS_STATE_INCLUDE`: one scanner per file, nested without a count) and
    /// BIND's `pushfile` (`lib/dns/master.c`) have no bound; the zones of RFC 1035 §5.1 use one level.
    pub include_depth: usize,
    /// Errors a load reports before it gives up: 100. A zone of wrong data would report each record; the first
    /// hundred are what a person reads. Knot's checker (`src/knot/zone/semantic-check.c`) reports them all.
    pub errors: usize,
    /// Iterations of the NSEC3 chain the apex names: 150, the validator's cap of D74 (Unbound 1.26's
    /// `val-nsec3-keysize-iterations`, 150 for every key size; BIND's `DNS_NSEC3_MAXITERATIONS` is 50). An answer that
    /// proves a name absent hashes the next closer name, 1 + iterations SHA-1 blocks, and a load or an `apply`
    /// hashes each name twice, names × 2 × (1 + iterations) blocks, so a zone a third party supplies (a transfer)
    /// could make every query cost milliseconds and a load hours. RFC 5155 §10.3 allows up to 2500 (for the
    /// largest keys), Knot 3.6 loads up to 256 and NSD any count up to 65 535, but RFC 9276 §3.2 lets a validator
    /// call any count above 0 insecure or bogus: a zone above the cap does not validate at the large resolvers. The
    /// salt has no bound of its own (D235): its 255 octets make each iteration 5 blocks, a denial 60 µs at 150.
    pub nsec3_iterations: u16,
}

impl Limits {
    /// [`Limits::names`], at most 2³² − 1: a [`Host`](crate::node::Host) holds a node's position in 32 bits (D206).
    pub(crate) fn names_bound(&self) -> usize {
        position_bound(self.names)
    }

    /// [`Limits::records_per_rrset`], at most 2³² − 1: a [`Host`](crate::node::Host) holds a record's position in
    /// its `RRset` in 32 bits (D206).
    pub(crate) fn records_per_rrset_bound(&self) -> usize {
        position_bound(self.records_per_rrset)
    }
}

/// `limit`, at most what 32 bits count.
fn position_bound(limit: usize) -> usize {
    limit.min(usize::try_from(u32::MAX).unwrap_or(usize::MAX))
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            records: 1 << 24,
            names: 1 << 24,
            records_per_rrset: 100,
            rrsets_per_name: 100,
            rdata_bytes: 1 << 30,
            include_depth: 8,
            errors: 100,
            nsec3_iterations: 150,
        }
    }
}
