# dedens-zone

Zone text into a checked, immutable `Zone` (D204), the changesets between versions and their journal file (D207), and
what it answers (`answer.rs`, `reply.rs`, D206), with the signatures and proofs of a pre-signed zone (`denial.rs`,
D209); `src/lib.rs` says what each type is.

- A check goes in `Builder`: `add` for what one record shows, `finish` for what the whole zone does. Never over a
  finished `Zone`, which has lost the lines. A new error or warning is a variant of `ErrorKind` or `WarningKind`
  with its RFC section in the message, and a test in `tests/checks.rs` or `tests/marks.rs` that breaks a zone by it.
- A new bound is a `Limits` field with its default's reason and prior art in the doc, and a test in
  `tests/limits.rs` that reaches it; `fuzz/src/zone.rs` sets small ones so the fuzz target reaches them too.
- `Kind::Occluded { cut }` is every name below a delegation point or a DNAME owner; an empty non-terminal below one
  is occluded, not empty. `cut` is the index of the outermost cut's node in the sorted nodes, which `answer` reads
  instead of walking: the index must stay right when nodes are added or removed (`Zone::apply` rebuilds through
  `Builder`; `Zone::splice` leaves a change at or below a cut to `apply`, D231). `finish` finds them walking the
  names in canonical order: it relies on the names under a name being next to it.
- `Zone::apply` goes through `Builder` too (`from_zone`, `remove`, then `add`), so a check added to `add` or `finish`
  holds for a changed zone as for a loaded one; a record of the old zone has line 0 in a `Place`, a changeset's the
  number of its record. The journal is the only file I/O of the crate (blocking: callers run it off the serving
  thread); `journal::format` is pure bytes, which `fuzz` `journal_read` reads, and a change to the file's format
  changes its header, `MAGIC`, and `fuzz/seeds/example.journal` (`DEDENS_WRITE_SEED=1 cargo test -p dedens-zone
  fuzz_seed`).
- `Zone::splice` and `Zone::replace` (`splice.rs`, D231) build the touched names alone, with `Builder`'s own steps
  (`add`'s checks, `empty_non_terminals`, `hosts_of`), and copy the other nodes, renumbering their positions. What
  `finish` finds over the whole zone must hold for a copied node whatever the touched names hold, or the change goes
  to `apply` (`UNSPLICED`, a signed zone, a cut): a check added to `finish` says which, with a case in
  `tests/splice.rs`, whose proptest compares every splice with `Zone::from_records` and, where no cut is in play,
  checks that the nodes left alone are shared: a fallback to `apply` is correct, so only that check sees it. A
  node's name, RRsets and hosts are shared with the versions it was copied from (`Arc`): a field added to `Node` is
  shared too, or every splice copies it.
- RRSIGs are kept apart from the `RRset`s, by the type they cover, so the CNAME check sees only NSEC beside a CNAME.
- `testdata/zones/every_type.zone` is the fuzzing seed of `dedens-proto`, and no zone for this loader (classes CH,
  HS, CLASS32, a name outside the zone): `tests/rfc_zones.rs` shows its refusals; do not edit it for the loader.
- DNAME has no typed text form yet: tests write it as `\#` generic RDATA.
- A change to `Zone::answer` goes with `fuzz/src/zone.rs` (`zone_answer`), `tests/answer.rs` (the RFC examples)
  and `tests/reference.rs` (Knot and NSD, by D203's rules); a difference there is D203's or a bug, never a changed
  expectation. The answer must not allocate zone data: bench `answer_zone` and `reply_zone` after touching it, the
  127-label and DNAME-growth cases included (`locate` is one bisection for a name that is a node and at most two for
  one that is not, `step` adds one for the wildcard; never a search per ancestor or a walk from the apex).
- `Zone`'s nodes are a sorted `Vec`, not a map (D206): a lookup by a name that lives shorter than the zone must still
  return a node that lives as long as the zone. `locate` bisects for the name asked and, if it is no node, takes the
  closest encloser from the node before it, relying on D204: every ancestor of a node is a node, so the name's
  closest encloser is the ancestor it shares the most labels with that node. `fn address_node` reads an occluded
  node's cut the same way, with no walk.
- Every search of the nodes compares `Keys` (`keys.rs`), one per node in the nodes' order, never `Name::cmp`: the
  name asked is keyed once (`Name::key`); the closest encloser's key is a slice of it, and the wildcard's that slice
  and `*\0`, never a name rebuilt. `Keys::new` asserts (debug builds) that the keys are in the nodes' order.
  `finish` builds the keys with the nodes, like `cut` and `Denial`; anything that moves nodes goes through `Builder`,
  or through `splice.rs`, which splices the keys with them (`keys::Spliced`).
- The additional section's hosts are node places too (`Node::hosts`, D206): `finish` finds them last, from the final
  kinds and keys, so `reply::additional` never reads RDATA or looks a host up. The rule of which host gives its
  addresses is `fn address_node` in `builder.rs`; `tests/additional.rs`'s `looked_up` is the same rule applied when
  asked, on purpose (the oracle), and the two change together. A `Host` holds `u32` positions: the builder bounds
  `Limits::names` and `Limits::records_per_rrset` at `u32::MAX` (`names_bound`, `records_per_rrset_bound`), so they
  fit. `Node`'s equality names every field and skips `hosts`, derived.
- A node holding only NSEC3 records with no node below it is no name for `answer` (RFC 5155 §7.2.8): the builder
  marks it (`Node::is_proof_only`), it is absent when asked for and no wildcard source, and `locate` takes its
  parent as the closest encloser of a name below it (the label count less one: no bisection more when the parent is
  the apex, one otherwise). With a node below it, it is an empty non-terminal like any other. Any client
  can ask for a name below a hash owner, so this is a query shape, not an odd zone (D206). An NSEC3 owner that is
  not one label below the apex is warned of at load (`WarningKind::Nsec3Owner`) and still differs from Knot (TODECIDE).
- The `Denial` index (D209) holds node places: built in `finish` from the final nodes, after the chain is checked,
  so it is never patched; anything that moves nodes goes through `Builder`. Its NSEC3 hashes come from owner labels;
  each node also holds, from `Denial::new`, the places of its NSEC3 record and of the one covering its wildcard
  (`Node::nsec3`, found by hashing at load). A query hashes the next closer name only, the one that is no node;
  never hash another at query time (an NXDOMAIN's cost is the client's to choose, D209).
- With DO every proof `fill` adds is checked twice in `tests/signed.rs`: by `dedens-dnssec`'s validator where the
  keys verify (RFC 4035 zone, root, the NSEC3 zone Knot signed) and by `denial::prove` everywhere. A new proof case
  gets a case there; the RFC Appendix B responses are read from `docs/rfc/archive/`, never copied into the test.
