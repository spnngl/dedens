//! A version spliced from the last, the names a change touches built again and the others copied (D231, RFC 1995 §4).
//!
//! A splice gives what [`Zone::apply`] gives, hosts and order of RDATA included, which the `Debug` of the zones
//! compares: the example zones of RFC 1034 and RFC 1995, and zones of names with empty non-terminals between them,
//! hosts, a wildcard, a delegation and a DNAME, each version a choice of lines.

use dedens_proto::{Class, Name, Record, Ttl};
use dedens_testkit::dns;
use dedens_zone::{Changeset, Kind, Limits, Loaded, Node, Unit, WarningKind, Zone};
use proptest::collection::vec;
use proptest::prelude::*;

use crate::util::{APEX, load, load_files, zone_file};

/// The lines a version of a zone is chosen from, after [`APEX`].
const LINES: [&str; 26] = [
    "@ MX 1 a",
    "@ NS a",
    "a A 192.0.2.1",
    "a A 192.0.2.2",
    "a 300 A 192.0.2.2",
    "a TXT \"t\"",
    "b.a A 192.0.2.3",
    "c.b.a TXT \"c\"",
    "c.b.a AAAA 2001:db8::4",
    "k.j.i A 192.0.2.10",
    "j.i MX 10 k.j.i",
    "x MX 10 y.x",
    "x 600 MX 20 a",
    "y.x A 192.0.2.5",
    "*.x TXT \"w\"",
    "z.*.x A 192.0.2.6",
    "m SRV 0 0 53 a",
    "m SRV 0 0 53 b.a",
    "m SRV 0 0 53 k.j.i",
    "n CNAME m",
    "d NS ns.d",
    "ns.d A 192.0.2.7",
    "e.d A 192.0.2.8",
    "q DNAME \\# 11 0178076578616d706c6500",
    "w.q A 192.0.2.9",
    "ns AAAA 2001:db8::1",
];

/// The owners of [`LINES`] at, or below, a cut when the zone has it.
const CUT: [&str; 5] = ["d", "ns.d", "e.d", "q", "w.q"];

/// The units a replace is chosen from, besides the apex, which holds the SOA.
fn units() -> [Unit; 10] {
    let name = |n: &str| dns(&format!("{n}.example."));
    [
        Unit::Below(name("a")),
        Unit::Name(name("x")),
        Unit::Below(name("x")),
        Unit::Below(name("i")),
        Unit::Name(name("m")),
        Unit::Name(name("n")),
        Unit::Below(name("d")),
        Unit::Name(name("q")),
        Unit::Below(name("e.d")),
        Unit::Name(name("ns")),
    ]
}

/// The owner of a line of [`LINES`].
fn owner(line: &str) -> &str {
    line.split_once(' ').map_or(line, |(owner, _)| owner)
}

/// Whether `unit` holds the owner `owner` of a line.
fn holds(unit: &Unit, owner: &str) -> bool {
    let name = if owner == "@" {
        dns("example.")
    } else {
        dns(&format!("{owner}.example."))
    };
    match unit {
        Unit::Name(unit) => *unit == name,
        Unit::Below(unit) => name.is_within(unit),
    }
}

/// [`APEX`] at `serial`, and `lines`.
fn text<'l>(serial: u32, lines: impl Iterator<Item = &'l str>) -> String {
    let apex = APEX.replace(" hostmaster 1 ", &format!(" hostmaster {serial} "));
    lines.fold(apex, |text, line| format!("{text}{line}\n"))
}

/// The lines of [`LINES`] `mask` chooses.
fn chosen(mask: &[bool]) -> impl Iterator<Item = &'static str> {
    LINES
        .into_iter()
        .zip(mask)
        .filter(|(_, on)| **on)
        .map(|(line, _)| line)
}

/// The zone of `text`, `None` if it fails its checks.
fn zone(text: &str) -> Option<Zone> {
    load(text).ok().map(|loaded| loaded.zone)
}

/// The records of `zone` owned by a name of `units`, as the zone holds them.
fn records_of(zone: &Zone, units: &[Unit]) -> Vec<Record<'static>> {
    zone.nodes()
        .filter(|(name, _)| {
            units.iter().any(|unit| match unit {
                Unit::Name(unit) => unit == *name,
                Unit::Below(unit) => name.is_within(unit),
            })
        })
        .flat_map(|(name, node)| {
            node.rrsets().flat_map(move |(_, set)| {
                set.rdatas().iter().map(move |rdata| Record {
                    name: name.clone(),
                    class: Class::IN,
                    ttl: set.ttl(),
                    rdata: rdata.clone(),
                })
            })
        })
        .collect()
}

/// Whether `spliced` has the `RRset`s of every name with a record `diff` leaves alone at the address they have in
/// `old`: those nodes were copied, not built again as a fallback to [`Zone::apply`] does, which gives the same zone.
fn shares(old: &Zone, spliced: &Zone, diff: &Changeset) -> bool {
    let touched: Vec<&Name<'static>> = [diff.from_soa()]
        .into_iter()
        .chain(diff.removed())
        .chain(diff.added())
        .map(|record| &record.name)
        .collect();
    old.nodes()
        .filter(|(name, node)| node.rrsets().len() > 0 && !touched.contains(name))
        .all(|(name, node)| {
            spliced.node(name).is_some_and(|copy| {
                node.rrsets().len() == copy.rrsets().len()
                    && node
                        .rrsets()
                        .zip(copy.rrsets())
                        .all(|((_, old), (_, new))| {
                            std::ptr::eq(old.rdatas().as_ptr(), new.rdatas().as_ptr())
                        })
            })
        })
}

/// A splice copies the names a change leaves alone, and builds a name an empty non-terminal stood for: a record added
/// at `b.a`, which only `c.b.a` made a name, is a splice, not a fallback to a build.
#[test]
fn a_splice_copies_the_names_a_change_leaves_alone() {
    let kept = ["c.b.a TXT \"c\"", "x MX 10 y.x", "y.x A 192.0.2.5"];
    let old = zone(&text(1, kept.into_iter().chain(["a A 192.0.2.1"]))).expect("a zone");
    let new = zone(&text(2, kept.into_iter().chain(["a A 192.0.2.2"]))).expect("a zone");
    let diff = Zone::diff(&old, &new).expect("ahead");
    let spliced = old.splice(&diff, &Limits::default()).expect("splices").zone;
    assert!(shares(&old, &spliced, &diff));
    let applied = old.apply(&diff, &Limits::default()).expect("applies").zone;
    assert!(!shares(&old, &applied, &diff), "a build copies nothing");

    let new = zone(&text(
        3,
        kept.into_iter().chain(["a A 192.0.2.1", "b.a A 192.0.2.3"]),
    ))
    .expect("a zone");
    let old = zone(&text(2, kept.into_iter().chain(["a A 192.0.2.1"]))).expect("a zone");
    let diff = Zone::diff(&old, &new).expect("ahead");
    let spliced = old.splice(&diff, &Limits::default()).expect("splices").zone;
    assert!(
        shares(&old, &spliced, &diff),
        "a record at an empty non-terminal"
    );
    assert_eq!(format!("{spliced:?}"), format!("{new:?}"));
}

/// RFC 1995 §7: the example's first version spliced into its third is the third, as the changeset applied gives it.
#[test]
fn s4_a_splice_of_the_rfc_1995_versions_gives_what_apply_gives() {
    let load = |file: &str| {
        let ttl = Some(Ttl::from_wire(3600));
        load_files(
            "JAIN.AD.JP.",
            &zone_file(file),
            ttl,
            &[],
            &Limits::default(),
        )
        .expect("a valid zone")
        .zone
    };
    let (old, new) = (load("rfc1995_jain_v1.zone"), load("rfc1995_jain_v3.zone"));
    let diff = Zone::diff(&old, &new).expect("ahead");
    let spliced = old.splice(&diff, &Limits::default()).expect("splices");
    let applied = old.apply(&diff, &Limits::default()).expect("applies");
    assert_eq!(format!("{:?}", spliced.zone), format!("{:?}", applied.zone));
    assert_eq!(spliced.zone, new);
}

/// RFC 1034 §4.2.1: a name added before the delegations of the root zone of RFC 1034 §6.1 moves them, and the
/// names below each keep their cut, found again where it went.
#[test]
fn a_splice_moves_the_cuts_of_the_rfc_1034_root_zone() {
    let text = zone_file("rfc1034_root.zone");
    let load = |text: &str| {
        load_files(".", text, None, &[], &Limits::default())
            .expect("a valid zone")
            .zone
    };
    let old = load(&text);
    let serial = old.soa().serial;
    let next = text.replacen(&format!(" {serial} "), &format!(" {} ", serial + 1), 1);
    let new = load(&format!("{next}NEW.ARPA. A 10.0.0.9\n"));
    let diff = Zone::diff(&old, &new).expect("ahead");
    let spliced = old.splice(&diff, &Limits::default()).expect("splices").zone;
    let applied = old.apply(&diff, &Limits::default()).expect("applies").zone;
    assert_eq!(format!("{spliced:?}"), format!("{applied:?}"));
    let Some(Kind::Occluded { cut }) = spliced.node(&dns("A.ISI.EDU.")).map(Node::kind) else {
        panic!("A.ISI.EDU. is glue below EDU.");
    };
    assert_eq!(
        spliced.nodes().nth(cut).map(|(name, _)| name.clone()),
        Some(dns("EDU."))
    );
}

/// The report of a splice warns of the names it touched, not of the others, warned of when their version was built:
/// a delegation with no glue is warned of by a build, not by the splice of a change elsewhere, whose records of
/// different TTLs it warns of.
#[test]
fn a_splice_warns_of_the_touched_names_only() {
    let old = zone(&text(1, ["d NS ns.d"].into_iter())).expect("a zone");
    let new = zone(&text(
        2,
        ["d NS ns.d", "a A 192.0.2.1", "a A 192.0.2.2"].into_iter(),
    ))
    .expect("a zone");
    let mut added = records_of(&new, &[Unit::Name(dns("a.example."))]);
    added[0].ttl = Ttl::from_wire(60);
    let changeset =
        Changeset::new(old.soa_record(), new.soa_record(), Vec::new(), added).expect("a changeset");
    let kinds = |loaded: &Loaded| -> Vec<WarningKind> {
        loaded
            .report
            .warnings
            .iter()
            .map(|w| w.kind.clone())
            .collect()
    };
    let applied = old.apply(&changeset, &Limits::default()).expect("applies");
    assert!(
        kinds(&applied)
            .iter()
            .any(|k| matches!(k, WarningKind::MissingGlue { .. })),
        "{:?}",
        kinds(&applied)
    );
    let spliced = old.splice(&changeset, &Limits::default()).expect("splices");
    assert!(
        matches!(kinds(&spliced)[..], [WarningKind::DifferentTtls { .. }]),
        "{:?}",
        kinds(&spliced)
    );
    assert_eq!(format!("{:?}", spliced.zone), format!("{:?}", applied.zone));
}

/// RFC 6672 §2.4: a DNAME taken from a name that keeps other records frees the names below it, which a splice leaves to
/// a build.
#[test]
fn a_dname_taken_out_frees_the_names_below() {
    let dname = "q DNAME \\# 11 0178076578616d706c6500";
    let kept = ["q TXT \"q\"", "w.q A 192.0.2.9", "x MX 10 w.q"];
    let old = zone(&text(1, kept.into_iter().chain([dname]))).expect("a zone");
    let new = zone(&text(2, kept.into_iter())).expect("a zone");
    let diff = Zone::diff(&old, &new).expect("ahead");
    let spliced = old.splice(&diff, &Limits::default()).expect("splices").zone;
    assert_eq!(format!("{spliced:?}"), format!("{new:?}"));
}

/// A splice is held to the limits a build is held to: a version at its records, RDATA bytes and names splices, its
/// report free of the warning of a name it did not touch; one over each is refused, as `Zone::apply` refuses it.
#[test]
fn a_splice_is_held_to_the_limits() {
    let old = zone(&text(1, ["d NS ns.d", "a A 192.0.2.1"].into_iter())).expect("a zone");
    let lines = [
        "d NS ns.d",
        "a A 192.0.2.1",
        "a A 192.0.2.2",
        "c.b.a TXT \"c\"",
    ];
    let new = zone(&text(2, lines.into_iter())).expect("a zone");
    let diff = Zone::diff(&old, &new).expect("ahead");
    let rdata_bytes = (new.nodes())
        .flat_map(|(_, node)| node.rrsets())
        .flat_map(|(_, set)| set.rdatas())
        .map(|rdata| rdata.wire().len())
        .sum();
    let at = Limits {
        records: new.record_count(),
        rdata_bytes,
        names: new.nodes().len(),
        ..Limits::default()
    };
    let spliced = old.splice(&diff, &at).expect("splices");
    assert_eq!(spliced.zone, new);
    assert_eq!(spliced.report.warnings, [], "no warning of the delegation");
    let over = [
        Limits {
            records: at.records - 1,
            ..at
        },
        Limits {
            rdata_bytes: at.rdata_bytes - 1,
            ..at
        },
        Limits {
            names: at.names - 1,
            ..at
        },
    ];
    for limits in over {
        assert!(old.splice(&diff, &limits).is_err(), "{limits:?}");
    }
}

/// A record outside the units is not the units' to replace.
#[test]
fn a_replace_with_a_record_outside_its_units_is_refused() {
    let old = zone(&text(1, ["a A 192.0.2.1"].into_iter())).expect("a zone");
    let new = zone(&text(2, ["a A 192.0.2.2"].into_iter())).expect("a zone");
    let units = [Unit::Name(dns("example."))];
    let records = records_of(&new, &[Unit::Below(dns("example."))]);
    assert_eq!(old.replace(&units, records, &Limits::default()), None);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1024))]

    /// Whatever two versions a few lines apart hold, the splice of their difference is the apply of it; and the replace of the records
    /// of some units is the zone built from the old records outside them and the new ones inside, with the
    /// difference of the two as its changeset.
    #[test]
    fn a_splice_gives_what_a_build_gives(
        old_lines in vec(any::<bool>(), LINES.len()),
        flipped in vec(0..LINES.len(), 1..4),
        chosen_units in vec(any::<bool>(), 10),
    ) {
        let mut new_lines = old_lines.clone();
        for at in flipped {
            new_lines[at] = !new_lines[at];
        }
        let old = zone(&text(1, chosen(&old_lines)));
        prop_assume!(old.is_some());
        let old = old.expect("a zone");
        let limits = Limits::default();
        let cut = |mask: &[bool]| {
            chosen(mask).any(|line| line.starts_with("d NS") || line.starts_with("q DNAME"))
        };
        if let Some(new) = zone(&text(2, chosen(&new_lines))) {
            let diff = Zone::diff(&old, &new).expect("ahead");
            let spliced = old.splice(&diff, &limits).expect("splices").zone;
            let applied = old.apply(&diff, &limits).expect("applies").zone;
            prop_assert_eq!(format!("{spliced:?}"), format!("{applied:?}"));
            prop_assert_eq!(&spliced, &new);
            // Without a cut or a DNAME in either version the splice is made, not left to a build.
            if !cut(&old_lines) && !cut(&new_lines) {
                prop_assert!(shares(&old, &spliced, &diff), "a splice falls back to a build");
            }
        }

        let mut units: Vec<Unit> = units()
            .into_iter()
            .zip(&chosen_units)
            .filter(|(_, on)| **on)
            .map(|(unit, _)| unit)
            .collect();
        units.push(Unit::Name(dns("example.")));
        let inside = |line: &str| units.iter().any(|unit| holds(unit, owner(line)));
        let lines = LINES
            .into_iter()
            .zip(old_lines.iter().zip(&new_lines))
            .filter(|(line, (old, new))| if inside(line) { **new } else { **old })
            .map(|(line, _)| line);
        let expected = zone(&text(2, lines));
        let records = expected.as_ref().map(|zone| records_of(zone, &units)).unwrap_or_default();
        let replaced = old.replace(&units, records, &limits);
        let near_cut = CUT.iter().any(|name| units.iter().any(|unit| holds(unit, name)));
        match (replaced, expected) {
            (Some(replaced), Some(expected)) => {
                prop_assert_eq!(format!("{:?}", replaced.loaded.zone), format!("{expected:?}"));
                prop_assert_eq!(replaced.changeset, Zone::diff(&old, &expected).expect("ahead"));
            }
            (None, Some(_)) => prop_assert!(
                near_cut && (cut(&old_lines) || cut(&new_lines)),
                "only a change at or below a cut is left to a build"
            ),
            (Some(_), None) => prop_assert!(false, "a replace makes a zone a build refuses"),
            (None, None) => {}
        }
    }
}
