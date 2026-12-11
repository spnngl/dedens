//! [`Settings`]: what a cluster domain is built with (D225), a plain struct step 08 fills from a zone entry's
//! `kubernetes:` source; the filters, bounds and TTL of `CoreDNS`'s `kubernetes` plugin (`plugin/kubernetes/setup.go`,
//! `ParseStanza`), with dedens's defaults.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::time::Duration;

use dedens_proto::{Name, Ttl};

use crate::Label;

/// What a cluster domain is built with: [`Mirror::new`](crate::Mirror::new) takes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// The cluster domain, `<zone>` of every name (the Kubernetes DNS specification §2.1).
    pub zone: Name<'static>,
    /// The reverse zones, each apex under `in-addr.arpa` or `ip6.arpa`, that hold the PTR records (§2.3.3, §2.4.3):
    /// the configuration lists them, as `ServiceCIDR` objects are not on every cluster. An address outside them all
    /// has no PTR.
    pub reverse: Vec<Name<'static>>,
    /// The TTL of every record; the SOA's is at most 300 s, its minimum this (`CoreDNS` `SOA`).
    pub ttl: ZoneTtl,
    /// The namespaces whose objects are mirrored.
    pub namespaces: Namespaces,
    /// The labels a Service and an `EndpointSlice` carry to be watched, `CoreDNS`'s `labels`: the `labelSelector` of
    /// the Services and `EndpointSlices` watches (step 07), which the mirror never sees fail; empty selects all.
    pub labels: Selector,
    /// The Service whose `clusterIPs` are the addresses of `ns.dns.<zone>`, the apex NS (D221; `CoreDNS` `nsAddrs`,
    /// `ns.go`, finds its own by its pod's addresses); `None`, or a Service with none: the NS has no address.
    pub ns_service: Option<ServiceKey>,
    /// The bounds of the mirror and of a version.
    pub bounds: Bounds,
    /// How long step 08 waits after a change before it builds.
    pub debounce: Debounce,
}

impl Settings {
    /// The defaults for the cluster domain `zone`: no reverse zone, every namespace, no label, no NS Service.
    #[must_use]
    pub fn new(zone: Name<'static>) -> Self {
        Self {
            zone,
            reverse: Vec::new(),
            ttl: ZoneTtl::DEFAULT,
            namespaces: Namespaces::All,
            labels: Selector::default(),
            ns_service: None,
            bounds: Bounds::default(),
            debounce: Debounce::default(),
        }
    }

    /// Checks the settings no type holds: step 08's configuration parser calls it.
    ///
    /// # Errors
    ///
    /// [`SettingsError`] for a [`min_interval`](Debounce::min_interval) under a second (the serial, the clock's
    /// seconds, would not be ahead of the last, [`next_serial`](crate::next_serial)), a cluster domain whose apex
    /// names (`ns.dns.<zone>`, `hostmaster.<zone>`, `dns-version.<zone>`) pass 255 bytes, which would fail every
    /// build ([`BuildError::TooLong`](crate::BuildError::TooLong)), a reverse zone that is under
    /// neither `in-addr.arpa` nor `ip6.arpa`, one listed twice, or one that is, contains or lies within the cluster
    /// domain: a PTR record and a name of the cluster domain would share a zone.
    pub fn validate(&self) -> Result<(), SettingsError> {
        if self.debounce.min_interval < Debounce::MIN_INTERVAL {
            return Err(SettingsError::MinInterval(self.debounce.min_interval));
        }
        if crate::build::apex_names(&self.zone).is_none() {
            return Err(SettingsError::ZoneTooLong(self.zone.clone()));
        }
        for (n, apex) in self.reverse.iter().enumerate() {
            let labels: Vec<&[u8]> = apex.labels().collect();
            let arpa = matches!(
                labels.as_slice(),
                [.., tree, root]
                    if root.eq_ignore_ascii_case(b"arpa")
                        && (tree.eq_ignore_ascii_case(b"in-addr") || tree.eq_ignore_ascii_case(b"ip6"))
            );
            if !arpa {
                return Err(SettingsError::ReverseOutsideArpa(apex.clone()));
            }
            let twice = (self.reverse[..n].iter())
                .any(|other| apex.is_within(other) && other.is_within(apex));
            if twice {
                return Err(SettingsError::ReverseTwice(apex.clone()));
            }
            if apex.is_within(&self.zone) || self.zone.is_within(apex) {
                return Err(SettingsError::ReverseOverlapsZone(apex.clone()));
            }
        }
        Ok(())
    }
}

/// Settings [`Settings::validate`] refuses.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SettingsError {
    /// A pause between builds under [`Debounce::MIN_INTERVAL`].
    #[error("the pause between builds, {0:?}, is under a second")]
    MinInterval(Duration),
    /// A cluster domain too long for the names of its apex.
    #[error("the cluster domain {0} is too long for the names of its apex")]
    ZoneTooLong(Name<'static>),
    /// A reverse zone that is under neither `in-addr.arpa` nor `ip6.arpa`.
    #[error("reverse zone {0} is under neither in-addr.arpa nor ip6.arpa")]
    ReverseOutsideArpa(Name<'static>),
    /// A reverse zone listed twice.
    #[error("reverse zone {0} is listed twice")]
    ReverseTwice(Name<'static>),
    /// A reverse zone that is, contains or lies within the cluster domain.
    #[error("reverse zone {0} overlaps the cluster domain")]
    ReverseOverlapsZone(Name<'static>),
}

/// A Service by namespace and name.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ServiceKey {
    /// The namespace.
    pub namespace: Label,
    /// The name.
    pub name: Label,
}

/// The TTL of a cluster domain's records, 0 to [`MAX`](Self::MAX) seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZoneTtl(u32);

impl ZoneTtl {
    /// 30 s, kubeadm's Corefile's `ttl 30` (`cmd/kubeadm/app/phases/addons/dns/manifests.go`), which step 01's
    /// captures answer with; `CoreDNS` without a `ttl` line uses 5 (`defaultTTL`, `kubernetes.go`).
    pub const DEFAULT: Self = Self(30);

    /// The longest, 3600 s: `CoreDNS`'s bound (`setup.go`, `ParseStanza`, "ttl must be in range [0, 3600]").
    pub const MAX: u32 = 3600;

    /// The TTL of `secs`, `None` past [`MAX`](Self::MAX).
    #[must_use]
    pub const fn new(secs: u32) -> Option<Self> {
        if secs <= Self::MAX {
            Some(Self(secs))
        } else {
            None
        }
    }

    /// The TTL.
    #[must_use]
    pub const fn get(self) -> Ttl {
        Ttl::from_wire(self.0)
    }
}

/// The namespaces whose objects are mirrored: `CoreDNS`'s `namespaces` and `namespace_labels`, which it refuses
/// together (`setup.go`: "`namespaces` and `namespace_labels` cannot both be set").
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Namespaces {
    /// Every namespace.
    #[default]
    All,
    /// Those listed (`namespaces`): an object of another namespace is not mirrored.
    Listed(BTreeSet<Label>),
    /// Those carrying the labels (`namespace_labels`): the `labelSelector` of the Namespaces watch (step 07). The
    /// objects of every namespace are mirrored, those of a namespace the mirror does not hold left out of the zone,
    /// so that a Namespace arriving after its Services brings them in.
    Labelled(Selector),
}

/// Equality label selectors, the `matchLabels` form (`apimachinery` `LabelSelector`): what `CoreDNS`'s `labels` and
/// `namespace_labels` take, without its set-based expressions.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Selector(BTreeMap<Box<str>, Box<str>>);

/// A label key or value Kubernetes would refuse.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("not a label {0}: {1:?}")]
pub struct SelectorError(&'static str, Box<str>);

impl Selector {
    /// The selector of `pairs`, each a key and the value it must equal.
    ///
    /// # Errors
    ///
    /// [`SelectorError`] for a key that is no qualified name or a value that is no label value, as Kubernetes checks
    /// them (`apimachinery/pkg/util/validation/validation.go`, `IsQualifiedName`, `IsValidLabelValue`).
    pub fn new<K, V>(pairs: impl IntoIterator<Item = (K, V)>) -> Result<Self, SelectorError>
    where
        K: Into<Box<str>>,
        V: Into<Box<str>>,
    {
        let mut map = BTreeMap::new();
        for (key, value) in pairs {
            let (key, value) = (key.into(), value.into());
            if !is_qualified_name(&key) {
                return Err(SelectorError("key", key));
            }
            if !(value.is_empty() || is_name_part(&value)) {
                return Err(SelectorError("value", value));
            }
            map.insert(key, value);
        }
        Ok(Self(map))
    }

    /// Whether it selects every object.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// The `labelSelector` query value: `key=value` pairs joined by `,`, empty when it selects all.
impl fmt::Display for Selector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (n, (key, value)) in self.0.iter().enumerate() {
            if n > 0 {
                f.write_str(",")?;
            }
            write!(f, "{key}={value}")?;
        }
        Ok(())
    }
}

/// `IsQualifiedName`: an optional DNS subdomain prefix and `/`, then a name part.
fn is_qualified_name(key: &str) -> bool {
    match key.split_once('/') {
        Some((prefix, name)) => is_subdomain(prefix) && is_name_part(name),
        None => is_name_part(key),
    }
}

/// The name part of a qualified name, and a non-empty label value: 1 to 63 alphanumerics, `-`, `_` and `.`, first
/// and last alphanumeric.
fn is_name_part(text: &str) -> bool {
    let bytes = text.as_bytes();
    (1..=63).contains(&bytes.len())
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        && bytes.first().is_some_and(u8::is_ascii_alphanumeric)
        && bytes.last().is_some_and(u8::is_ascii_alphanumeric)
}

/// `IsDNS1123Subdomain`: at most 253 bytes of labels joined by `.`.
fn is_subdomain(text: &str) -> bool {
    text.len() <= 253 && text.split('.').all(|label| label.parse::<Label>().is_ok())
}

/// The bounds of a mirror and of a version (D115): past one, the newest object is left out (of a version, the first
/// Service by age that no longer fits, a newer and smaller one may still), the rest kept correct, and the hit counted
/// ([`Hits`](crate::Hits), [`LeftOut`](crate::LeftOut)). `CoreDNS` bounds none: its informers hold whatever the API
/// lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds {
    /// Services mirrored.
    pub services: usize,
    /// `EndpointSlices` mirrored.
    pub slices: usize,
    /// Namespaces mirrored.
    pub namespaces: usize,
    /// Ready endpoints of a Service in a version, and records of a set (`Limits::records_per_rrset`).
    pub endpoints: usize,
    /// Records of a version, the reverse zones' included.
    pub records: usize,
    /// Records of a Service, its PTR records included: past it the Service is left out whole, so that one Service
    /// cannot take the budget of a version.
    pub records_per_service: usize,
}

impl Bounds {
    /// Ten times the 10,000 Services a cluster is tested with (`kubernetes/community`
    /// `sig-scalability/configs-and-limits/thresholds.md`).
    pub const SERVICES: usize = 100_000;
    /// Two per Service, one per address family of a dual-stack Service (the controller's 100 endpoints a slice,
    /// `--max-endpoints-per-slice`, leave a Service of more endpoints a few more).
    pub const SLICES: usize = 2 * Self::SERVICES;
    /// Ten times the 10,000 namespaces of `thresholds.md`.
    pub const NAMESPACES: usize = 100_000;
    /// Twenty times the 250 endpoints of a Service of `thresholds.md`, five times the 1000 the v1 Endpoints object
    /// is cut to (`maxCapacity`, `pkg/controller/endpoint/endpoints_controller.go`) and an `EndpointSlice` holds at
    /// most (`maxMaxEndpointsPerSlice`, `cmd/kube-controller-manager/app/options/endpointslicecontroller.go`).
    pub const ENDPOINTS: usize = 5000;
    /// Records of a version: 2^20, about twice the 510,000 that [`SERVICES`](Self::SERVICES) of the bench's shape
    /// take, a version of about 470 MB (`docs/benchmarks.md` "Kubernetes zone build (D225)").
    pub const RECORDS: usize = 1 << 20;
    /// Records of a Service: 2^16, four times the about 15,000 of a Service of [`ENDPOINTS`](Self::ENDPOINTS)
    /// endpoints (two addresses and a PTR each), and a sixteenth of [`RECORDS`](Self::RECORDS). SRV records count:
    /// a Service of that many endpoints with 11 named ports or more (15,000 + 5000 a port past 65,536) is left out
    /// whole.
    pub const RECORDS_PER_SERVICE: usize = 1 << 16;
}

impl Default for Bounds {
    fn default() -> Self {
        Self {
            services: Self::SERVICES,
            slices: Self::SLICES,
            namespaces: Self::NAMESPACES,
            endpoints: Self::ENDPOINTS,
            records: Self::RECORDS,
            records_per_service: Self::RECORDS_PER_SERVICE,
        }
    }
}

/// How long step 08 waits after a change before it builds a version: until no change came for `quiet`, and at most
/// `max` after the first; and how long it waits between two builds, [`pause`](Self::pause). Builds never queue behind
/// one another: the changes that come during a build or its pause make one build, after the pause, so that the
/// staleness of a version is at most the build and the pause before it, `max` and the build after the first change
/// (`docs/benchmarks.md` "Kubernetes zone build (D225)").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Debounce {
    /// The quiet period.
    pub quiet: Duration,
    /// The longest wait.
    pub max: Duration,
    /// The shortest pause between the end of a build and the start of the next.
    pub min_interval: Duration,
}

impl Debounce {
    /// The quiet period: the controller writes a dual-stack Service's two slices in the same sync, 4 ms apart at the
    /// median and 23 ms at most (40 syncs on kind, D231), which one version holds, as the second of two would wait
    /// the pause; a rollout's changes come in bursts (step 01's churn capture: up to 22 a second), which `MAX` bounds.
    /// The change-to-answer lag holds it whole (D231).
    pub const QUIET: Duration = Duration::from_millis(30);
    /// The longest wait: under a rollout's stream of changes (6.5 a second over 12 s in the churn capture) a build
    /// waits one second at most.
    pub const MAX: Duration = Duration::from_secs(1);
    /// The shortest pause between builds: a second, so that a version's serial, the clock's seconds, is ahead of the
    /// last ([`next_serial`](crate::next_serial)), and a build takes half a core at most.
    pub const MIN_INTERVAL: Duration = Duration::from_secs(1);

    /// How long to wait after a build of `last_build` before the next: the longer of
    /// [`min_interval`](Self::min_interval) and `last_build`, so that builds take half a core at most whatever the size of the cluster, and never queue.
    #[must_use]
    pub fn pause(&self, last_build: Duration) -> Duration {
        self.min_interval.max(last_build)
    }
}

impl Default for Debounce {
    fn default() -> Self {
        Self {
            quiet: Self::QUIET,
            max: Self::MAX,
            min_interval: Self::MIN_INTERVAL,
        }
    }
}
