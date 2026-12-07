//! The names of a Kubernetes cluster domain no zone holds (D224): pod names and the namespaces' own names,
//! answered by the authoritative stage before the cluster domain's zone (D221).
//!
//! The specification (`kubernetes/dns` `docs/specification.md`) has neither; its §3 lets an implementation answer
//! more names than its own. These are those of `CoreDNS` with `pods insecure` or `pods disabled`
//! (`plugin/kubernetes/kubernetes.go`, `findPods`, `findServices`): with [`Pods::Insecure`],
//! `<address>.<ns>.pod.<zone>` is the address its first label writes, `-` for each `.` or `:`, for any namespace
//! that exists; `pod.<zone>`, `<ns>.pod.<zone>`, `svc.<zone>` and `<ns>.svc.<zone>` exist without records, so no
//! NXDOMAIN denies the names below them (RFC 8020 §2). With [`Pods::Disabled`] no name below `pod.<zone>` exists.

use std::cmp::Ordering;
use std::net::IpAddr;

use dedens_proto::{MAX_LABEL_LEN, Name};

/// Whether the pod names of a cluster answer: `pods` of `CoreDNS`'s Corefile, but for `verified`, which D221 rejects.
///
/// `Insecure` answers any address, so any client of any address gets an authoritative record for
/// `169-254-169-254.<ns>.pod.<zone>`, the address of a cloud's metadata service, or `127-0-0-1.<ns>.pod.<zone>`: a
/// filter that trusts the cluster's domain (SSRF) or a resolver that does not apply its DNS rebinding protection to
/// it is bypassed (D224).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pods {
    /// `<address>.<ns>.pod.<zone>` answers the address its label writes, `CoreDNS`'s `pods insecure`.
    Insecure,
    /// No name below `pod.<zone>` exists, `CoreDNS`'s `pods disabled`, its default.
    Disabled,
}

/// The namespaces of a cluster, at one version of its zone: what its pod and namespace names answer (D224).
///
/// Replaced with the zone's version, as the zone is (D204).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cluster {
    /// The names in ASCII lowercase, sorted, none twice.
    namespaces: Box<[Box<[u8]>]>,
    pods: Pods,
}

/// What the cluster says of a name of its zone, before the zone does (D224).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Said {
    /// Not a name of the cluster's: the zone answers.
    Zone,
    /// `svc.<zone>`, or `<ns>.svc.<zone>` of a namespace: the zone answers, but where it has no such name, the
    /// name exists without records (`findServices`).
    Exists,
    /// The name exists without records: `pod.<zone>`, `<ns>.pod.<zone>` of a namespace ([`Pods::Insecure`]).
    NoData,
    /// No such name: a pod name of no namespace, whose first label is no address, or with more labels; with
    /// [`Pods::Disabled`], any below `pod.<zone>`.
    NxDomain,
    /// A pod name: the address its first label writes.
    Address(IpAddr),
}

impl Cluster {
    /// The cluster of `namespaces`, compared without case as names are (RFC 4343), its pod names as `pods` says.
    pub fn new<N: AsRef<[u8]>>(namespaces: impl IntoIterator<Item = N>, pods: Pods) -> Self {
        let mut namespaces: Vec<Box<[u8]>> = namespaces
            .into_iter()
            .map(|namespace| namespace.as_ref().to_ascii_lowercase().into())
            .collect();
        namespaces.sort_unstable();
        namespaces.dedup();
        Self {
            namespaces: namespaces.into(),
            pods,
        }
    }

    /// Whether `label` names a namespace of the cluster, whatever its case. Allocates nothing.
    pub(crate) fn has(&self, label: &[u8]) -> bool {
        self.namespaces
            .binary_search_by(|namespace| caseless(namespace, label))
            .is_ok()
    }

    /// What the cluster says of `name`, `depth` labels below the cluster domain.
    pub(crate) fn said(&self, name: &Name<'_>, depth: usize) -> Said {
        // The labels below the apex, nearest it first: the kind, the namespace, the address.
        let mut near: [&[u8]; 3] = [&[]; 3];
        let kept = depth.min(near.len());
        for (label, slot) in name
            .labels()
            .skip(depth - kept)
            .take(kept)
            .zip(near[..kept].iter_mut().rev())
        {
            *slot = label;
        }
        let [kind, namespace, address] = near;
        if kind.eq_ignore_ascii_case(b"pod") {
            match (depth, self.pods) {
                (1, _) => Said::NoData,
                (2, Pods::Insecure) if self.has(namespace) => Said::NoData,
                (3, Pods::Insecure) if self.has(namespace) => {
                    pod(address).map_or(Said::NxDomain, Said::Address)
                }
                _ => Said::NxDomain,
            }
        } else if kind.eq_ignore_ascii_case(b"svc")
            && (depth == 1 || depth == 2 && self.has(namespace))
        {
            Said::Exists
        } else {
            Said::Zone
        }
    }
}

/// `namespace`, in ASCII lowercase, against `label` in any case.
fn caseless(namespace: &[u8], label: &[u8]) -> Ordering {
    namespace
        .iter()
        .copied()
        .cmp(label.iter().map(u8::to_ascii_lowercase))
}

/// The address the label of a pod name writes, as `CoreDNS` reads it (`findPods`): with three `-` and no `--`, an
/// IPv4 address with `.` for `-`, else an IPv6 address with `:` for `-`, an IPv4-mapped one being its IPv4 address
/// (Go's `To4`, which the A answer of `CoreDNS` takes). Only hex digits and `-`: `CoreDNS` reads the label as text,
/// where a `.` or a `:` a wire label holds (RFC 2181 §11) is escaped and no address. Allocates nothing.
fn pod(label: &[u8]) -> Option<IpAddr> {
    if !label
        .iter()
        .all(|&byte| byte.is_ascii_hexdigit() || byte == b'-')
    {
        return None;
    }
    let mut buf = [0; MAX_LABEL_LEN];
    let text = buf.get_mut(..label.len())?;
    let fields = label.split(|&byte| byte == b'-').count();
    let separator = if fields == 4 && !label.windows(2).any(|pair| pair == b"--") {
        b'.'
    } else {
        b':'
    };
    for (to, &from) in text.iter_mut().zip(label) {
        *to = if from == b'-' { separator } else { from };
    }
    let address: IpAddr = std::str::from_utf8(text).ok()?.parse().ok()?;
    Some(address.to_canonical())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pod_labels_read_as_core_dns_reads_them() {
        let v4 = |text: &str| Some(IpAddr::V4(text.parse().expect("an IPv4 address")));
        let v6 = |text: &str| Some(IpAddr::V6(text.parse().expect("an IPv6 address")));
        assert_eq!(pod(b"10-244-0-7"), v4("10.244.0.7"));
        assert_eq!(pod(b"fd00-10-244--7"), v6("fd00:10:244::7"));
        // CoreDNS's `endpointHostname` ends a trailing `-` with `0`; `findPods` reads both.
        assert_eq!(pod(b"fd00--0"), v6("fd00::"));
        assert_eq!(pod(b"fd00--"), v6("fd00::"));
        assert_eq!(pod(b"--ffff-a00-1"), v4("10.0.0.1"));
        assert_eq!(pod(b"FD00--1"), v6("fd00::1"));
        // Three dashes with `--`: IPv6.
        assert_eq!(pod(b"1--2-3"), v6("1::2:3"));
        for no in [
            &b"blah"[..],
            b"",
            b"1-2-3",
            b"1-2-3-4-5",
            b"256-0-0-1",
            b"010-0-0-1",
            b"fd00-1-2-3",
            b"10-244-0-7\xff",
            // A `.`, a `:` or a `%` a wire label may hold: Go sees an escape, or no address.
            b"10.244.0.7",
            b"--ffff-1.2.3.4",
            b"fe80--1%eth0",
            b"1:2::3",
            // Five hex digits.
            b"fd000--1",
        ] {
            assert_eq!(pod(no), None, "{}", String::from_utf8_lossy(no));
        }
        assert_eq!(pod(&[b'1'; MAX_LABEL_LEN + 1]), None);
    }

    #[test]
    fn namespaces_without_case() {
        let cluster = Cluster::new(["Labelled", "plain", "plain"], Pods::Insecure);
        assert_eq!(cluster.namespaces.len(), 2);
        assert!(cluster.has(b"labelled"));
        assert!(cluster.has(b"LABELLED"));
        assert!(cluster.has(b"Plain"));
        assert!(!cluster.has(b"label"));
        assert!(!cluster.has(b"labelledx"));
        assert!(!Cluster::new(Vec::<&str>::new(), Pods::Insecure).has(b"plain"));
    }
}
