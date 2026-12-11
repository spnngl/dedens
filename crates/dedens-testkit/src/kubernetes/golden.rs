//! The golden comparison of D229: `dedensd`'s answer to a query against `CoreDNS`'s on the same cluster, each read
//! into an [`Answer`] and normalized, every difference in [`KNOWN`] with its reason. The offline test of `dedensd`
//! reads `CoreDNS`'s answers from the captures (D220); `just kind-golden` asks both servers on a kind cluster and
//! compares with `examples/kind_golden.rs`.

use std::collections::{BTreeMap, BTreeSet};

use dedens_proto::edns::EdnsOption;
use dedens_proto::rdata::RData;
use dedens_proto::{Flags, Message, Question, Rcode, Record};

/// A response as compared: its question, code, AA flag, Extended DNS Errors and sections. What else differs between
/// two servers giving the same answer is left out: the ID, the other flags, the EDNS size, padding and cookies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    /// The question answered.
    pub question: Question<'static>,
    /// The response code.
    pub rcode: Rcode,
    /// Whether AA is set.
    pub authoritative: bool,
    /// The info codes of the Extended DNS Errors (RFC 8914 §2), in order.
    pub ede: Vec<u16>,
    /// The answer section.
    pub answer: Vec<Record<'static>>,
    /// The authority section.
    pub authority: Vec<Record<'static>>,
    /// The additional section, without the OPT record.
    pub additional: Vec<Record<'static>>,
}

/// A part of an [`Answer`] two servers may answer differently.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Part {
    /// The response code, AA and the Extended DNS Errors.
    Code,
    /// The answer section.
    Answer,
    /// The authority section.
    Authority,
    /// The additional section.
    Additional,
}

/// Where `CoreDNS`'s answers come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Run {
    /// The captures, `dedensd` beside the replayed API server, `kube-dns` its `ns_service` (`apps/dedensd/tests`).
    Captured,
    /// A kind cluster, `dedensd` deployed by `deploy/kubernetes/`, its own Service its `ns_service`
    /// (`just kind-golden`).
    Live,
}

/// A difference of `dedensd` from `CoreDNS` the comparison expects: the captures it shows in, where, and why.
#[derive(Debug, Clone, Copy)]
pub struct Known {
    /// The stems of the captures (`testdata/kubernetes/<minor>/coredns/<stem>.txt`) it shows in.
    pub stems: &'static [&'static str],
    /// The parts that differ.
    pub parts: &'static [Part],
    /// The runs it shows in.
    pub runs: &'static [Run],
    /// Why `dedensd` answers otherwise.
    pub reason: &'static str,
}

/// Both runs.
const BOTH: &[Run] = &[Run::Captured, Run::Live];

/// The stems `CoreDNS` answers from its upstream (kubeadm's `fallthrough in-addr.arpa ip6.arpa`). Live, the upstream
/// is the runner's network, which may name the address (a cloud's resolver names its private ones), so their answer
/// sections are not compared.
const FALLTHROUGH: &[&str] = &[
    "ptr-never-ready-0",
    "ptr-never-ready-1",
    "ptr-never-ready-published-1",
    "ptr-terminating-1",
];

/// Every difference of `dedensd` from `CoreDNS` (D229): a part of a capture differing and not listed fails the
/// comparison, and so does one listed and not differing.
pub const KNOWN: &[Known] = &[
    Known {
        stems: &["_tcp.named-ports.SRV"],
        parts: &[Part::Code],
        runs: BOTH,
        reason: "`_tcp.<svc>` is an empty non-terminal above the SRV names, NOERROR (RFC 8020 §2); CoreDNS NXDOMAIN",
    },
    Known {
        stems: &["apex.NS"],
        parts: &[Part::Answer, Part::Additional],
        runs: BOTH,
        reason: "the NS is `ns.dns.<zone>`, the SOA's MNAME, its addresses dedensd's Service's (D221); CoreDNS names \
                 its Service",
    },
    Known {
        stems: &["ns.dns.A"],
        parts: &[Part::Answer],
        runs: &[Run::Live],
        reason: "`ns.dns.<zone>` has the addresses of dedensd's own Service (D221); CoreDNS's, kube-dns's",
    },
    Known {
        stems: &["ns.dns.AAAA"],
        parts: &[Part::Answer, Part::Authority],
        runs: &[Run::Live],
        reason: "`ns.dns.<zone>` has the IPv6 address of dedensd's own Service, dual-stack (D228) on kind's \
                 dual-stack cluster (D221); CoreDNS's, kube-dns's, IPv4 alone, so NODATA",
    },
    Known {
        stems: &["external-name.A", "external-name.AAAA"],
        parts: &[Part::Answer],
        runs: BOTH,
        reason: "an authority answers the CNAME to a name outside its zones alone (RFC 1034 §4.3.2); CoreDNS asks \
                 its upstream for the target",
    },
    Known {
        stems: &["manual.A", "manual.AAAA"],
        parts: &[Part::Answer],
        runs: BOTH,
        reason: "an FQDN EndpointSlice publishes nothing (D221); CoreDNS adds its CNAME beside the addresses, \
                 which RFC 1034 §3.6.2 forbids",
    },
    Known {
        stems: &["nothing.svc.SOA"],
        parts: &[Part::Code],
        runs: BOTH,
        reason: "`<ns>.svc` of no namespace is NXDOMAIN whatever the type (D224); CoreDNS answers SOA NODATA there",
    },
    Known {
        stems: &["outside.A"],
        parts: &[Part::Code, Part::Answer],
        runs: BOTH,
        reason: "dedensd serves the cluster's zones alone, REFUSED outside them; CoreDNS forwards (kubeadm's \
                 `forward . /etc/resolv.conf`)",
    },
    Known {
        stems: &["pod-name-endpoint.A"],
        parts: &[Part::Code, Part::Answer, Part::Authority],
        runs: BOTH,
        reason: "a name below `<addr>.<ns>.pod` is NXDOMAIN (D224); CoreDNS answers the address of its second label",
    },
    Known {
        stems: &["pod-name-unknown.ANY"],
        parts: &[Part::Answer, Part::Authority],
        runs: BOTH,
        reason: "ANY at a pod name answers its address (RFC 8482 §4.2, D224); CoreDNS NODATA",
    },
    Known {
        stems: &["pod-name-unknown.SRV"],
        parts: &[Part::Answer, Part::Authority, Part::Additional],
        runs: BOTH,
        reason: "a pod name has no SRV (D224, the spec names none); CoreDNS answers one to the name, port 0",
    },
    Known {
        stems: FALLTHROUGH,
        parts: &[Part::Code, Part::Authority],
        runs: BOTH,
        reason: "an address of no record in a reverse zone dedensd serves is its NXDOMAIN, AA with the SOA (RFC 2308 \
                 §2.1); CoreDNS falls through to its upstream (kubeadm's `fallthrough in-addr.arpa ip6.arpa`)",
    },
];

impl Answer {
    /// The answer of a capture (`text`): the `dedens` command line after `$ `, then the answer it printed in its
    /// human format: the question and code, each section's records, an owner and TTL left out repeating the line's
    /// above, the flags and sizes, the Extended DNS Errors.
    ///
    /// # Panics
    ///
    /// When `text` is not such an answer.
    #[must_use]
    #[track_caller]
    pub fn read(text: &str) -> Self {
        let mut lines = text.lines();
        let command = lines.next().unwrap_or_default();
        assert!(
            command.starts_with("$ dedens "),
            "a command line: {command}"
        );
        let mut head = lines.next().expect("a head line").split_whitespace();
        let (qname, qtype, rcode) = (
            head.next().expect("a name"),
            head.next().expect("a type"),
            head.next().expect("a code"),
        );
        let mut answer = Self {
            question: Question::new(
                qname.parse().expect("a name"),
                qtype.parse().expect("a type"),
            ),
            rcode: rcode.parse().expect("a code"),
            authoritative: false,
            ede: Vec::new(),
            answer: Vec::new(),
            authority: Vec::new(),
            additional: Vec::new(),
        };
        let mut section: Option<Part> = None;
        let (mut owner, mut ttl) = ("", 0);
        for line in lines {
            if let Some(row) = line.strip_prefix("  ") {
                let fields: Vec<&str> = row.split_whitespace().collect();
                // A row indented further repeats the owner, and its TTL unless it names one: a type never starts
                // with a digit.
                let rest = match (row.starts_with(' '), fields.as_slice()) {
                    (false, [o, t, rest @ ..]) => {
                        (owner, ttl) = (o, seconds(t));
                        rest
                    }
                    (true, [t, rest @ ..]) if t.starts_with(|c: char| c.is_ascii_digit()) => {
                        ttl = seconds(t);
                        rest
                    }
                    (true, rest) => rest,
                    (false, _) => unreachable!("a record row: {line}"),
                };
                let record: Record<'static> = format!("{owner} {ttl} {}", rest.join(" "))
                    .parse()
                    .expect("a record");
                match section {
                    Some(Part::Answer) => answer.answer.push(record),
                    Some(Part::Authority) => answer.authority.push(record),
                    Some(Part::Additional) => answer.additional.push(record),
                    Some(Part::Code) | None => unreachable!("a record out of a section: {line}"),
                }
                continue;
            }
            match line {
                "answer" => section = Some(Part::Answer),
                "authority" => section = Some(Part::Authority),
                "additional" => section = Some(Part::Additional),
                "no records" => {}
                _ if line.starts_with("EDE ") => {
                    let code = line["EDE ".len()..].split([' ', ':']).next();
                    answer
                        .ede
                        .push(code.and_then(|c| c.parse().ok()).expect("an info code"));
                }
                _ if line.ends_with(" bytes") => {
                    answer.authoritative = line.split(" · ").any(|word| word == "authoritative");
                }
                _ => unreachable!("an answer line: {line}"),
            }
        }
        answer
    }

    /// The answer `message` holds.
    ///
    /// # Panics
    ///
    /// When `message` has no question.
    #[must_use]
    #[track_caller]
    pub fn of(message: &Message<'_>) -> Self {
        let owned = |records: &[Record<'_>]| -> Vec<Record<'static>> {
            records.iter().map(|r| r.clone().into_owned()).collect()
        };
        let options = message.edns.iter().flat_map(|edns| &edns.options);
        Self {
            question: (message.questions.first().expect("a question").clone()).into_owned(),
            rcode: message.rcode(),
            authoritative: message.header.flags.contains(Flags::AA),
            ede: options
                .filter_map(|option| match option {
                    EdnsOption::Ede(error) => Some(error.code.0),
                    _ => None,
                })
                .collect(),
            answer: owned(&message.answer),
            authority: owned(&message.authority),
            additional: owned(&message.additional),
        }
    }

    /// The same answer, each section in the order of its records' text and each SOA serial 0: what two servers of
    /// one zone may answer apart (RFC 2181 §5: an `RRset` has no order; the serial is each server's, D225).
    #[must_use]
    pub fn normalized(mut self) -> Self {
        for section in [&mut self.answer, &mut self.authority, &mut self.additional] {
            for record in section.iter_mut() {
                if let RData::Soa(mut soa) = record.data() {
                    soa.serial = 0;
                    *record = Record::new(
                        record.name.clone(),
                        record.class,
                        record.ttl,
                        &RData::Soa(soa),
                    )
                    .into_owned();
                }
            }
            section.sort_by_cached_key(ToString::to_string);
        }
        self.ede.sort_unstable();
        self
    }

    /// The parts `self` and `other` answer apart, once normalized.
    ///
    /// # Panics
    ///
    /// When they answer different questions.
    #[must_use]
    #[track_caller]
    pub fn differences(&self, other: &Self) -> BTreeSet<Part> {
        let (a, b) = (self.clone().normalized(), other.clone().normalized());
        assert_eq!(a.question, b.question, "the same question");
        let code = |x: &Self| (x.rcode, x.authoritative, x.ede.clone());
        [
            (Part::Code, code(&a) != code(&b)),
            (Part::Answer, a.answer != b.answer),
            (Part::Authority, a.authority != b.authority),
            (Part::Additional, a.additional != b.additional),
        ]
        .into_iter()
        .filter_map(|(part, differs)| differs.then_some(part))
        .collect()
    }
}

/// `CoreDNS`'s answers and `dedensd`'s of `run` by capture stem, compared: what is wrong, a line each, none when
/// each difference is in [`KNOWN`] for `run` and each of its entries shows. Both must answer the same stems.
#[must_use]
pub fn compare(
    run: Run,
    coredns: &BTreeMap<String, Answer>,
    dedensd: &BTreeMap<String, Answer>,
) -> Vec<String> {
    let known = || KNOWN.iter().filter(|known| known.runs.contains(&run));
    let mut wrong = Vec::new();
    if !coredns.keys().eq(dedensd.keys()) {
        let (a, b): (BTreeSet<_>, BTreeSet<_>) =
            (coredns.keys().collect(), dedensd.keys().collect());
        wrong.push(format!(
            "not asked of both: {:?}",
            a.symmetric_difference(&b).collect::<Vec<_>>()
        ));
    }
    for known in known() {
        for stem in known.stems {
            if !coredns.contains_key(*stem) {
                wrong.push(format!("{stem}: listed and not asked"));
            }
        }
    }
    for (stem, theirs) in coredns {
        let Some(ours) = dedensd.get(stem) else {
            continue;
        };
        let listed: BTreeSet<Part> = known()
            .filter(|known| known.stems.contains(&stem.as_str()))
            .flat_map(|known| known.parts.iter().copied())
            .collect();
        let mut found = theirs.differences(ours);
        if run == Run::Live && FALLTHROUGH.contains(&stem.as_str()) {
            found.remove(&Part::Answer);
        }
        if found != listed {
            wrong.push(format!(
                "{stem}: {found:?} differ, {listed:?} listed\n  CoreDNS: {}\n  dedensd: {}",
                text(theirs),
                text(ours)
            ));
        }
    }
    wrong
}

/// `answer` normalized in one line, to show a difference.
fn text(answer: &Answer) -> String {
    let answer = answer.clone().normalized();
    let records = |records: &[Record<'_>]| {
        records
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(" | ")
    };
    format!(
        "{} aa={} ede={:?} answer [{}] authority [{}] additional [{}]",
        answer.rcode,
        answer.authoritative,
        answer.ede,
        records(&answer.answer),
        records(&answer.authority),
        records(&answer.additional)
    )
}

/// A TTL as `dedens` writes it, as `1h1s` or `0s`, in seconds.
#[track_caller]
fn seconds(text: &str) -> u32 {
    let (mut total, mut number) = (0, 0);
    for c in text.chars() {
        if let Some(digit) = c.to_digit(10) {
            number = number * 10 + digit;
            continue;
        }
        let unit = match c {
            'w' => 604_800,
            'd' => 86_400,
            'h' => 3_600,
            'm' => 60,
            's' => 1,
            _ => unreachable!("a TTL: {text}"),
        };
        total += number * unit;
        number = 0;
    }
    total
}
