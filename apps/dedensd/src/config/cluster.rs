//! A zone entry's `kubernetes:` (D227): the cluster domain the Kubernetes source builds, with `CoreDNS`'s settings
//! of its `kubernetes` plugin (`plugin/kubernetes/setup.go`, `ParseStanza`), or one of its reverse zones.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use anyhow::{Context as _, bail, ensure};
use dedens_kubernetes::{Bounds, Label, Namespaces, Selector, ServiceKey, Settings, ZoneTtl};
use dedens_proto::Name;
use dedens_server::Pods;
use serde::Deserialize;

use super::authoritative::Domain;
use crate::kubernetes::ClusterDomain;

/// How long the first version waits for the three lists unless written: `CoreDNS`'s 5 s (`setup.go`,
/// `startupTimeout`); past it, what listed serves.
const STARTUP_TIMEOUT_MS: u64 = 5000;

/// The longest startup timeout written: 5 minutes, past which a cluster whose lists never come is better told by a
/// zone that answers what listed; `0` waits for ever.
const MAX_STARTUP_TIMEOUT_MS: u64 = 300_000;

/// `kubernetes:` of a zone entry, as written: the cluster domain, or with `reverse_of` one of its reverse zones,
/// which takes nothing else.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct KubernetesFile {
    /// The cluster domain whose PTR records this reverse zone holds: a zone of the same stage.
    reverse_of: Option<Domain>,
    /// The TTL of every record, 0 to 3600 s; 30 unless written.
    ttl: Option<u32>,
    /// The namespaces mirrored; every one unless written.
    namespaces: Option<Vec<String>>,
    /// The labels of the namespaces mirrored, instead of `namespaces`.
    namespace_labels: Option<BTreeMap<String, String>>,
    /// The labels of the Services and `EndpointSlices` mirrored.
    labels: Option<BTreeMap<String, String>>,
    /// The Service whose cluster IPs are those of `ns.dns.<zone>`.
    ns_service: Option<ServiceFile>,
    /// Lower bounds than the defaults (D115, D225).
    bounds: Option<BoundsFile>,
    /// Whether `<address>.<namespace>.pod.<zone>` answers (D224): `insecure` unless written, as kubeadm's `CoreDNS`.
    /// `insecure` answers any address asked, `169-254-169-254.default.pod.<zone>` a metadata service's, so a filter
    /// against server-side request forgery that trusts the cluster domain is bypassed; `disabled` closes it.
    pods: Option<PodsFile>,
    /// How long the first version waits for the three lists before it serves what listed; `0` waits for them.
    startup_timeout_ms: Option<u64>,
}

/// A Service, as written.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ServiceFile {
    namespace: String,
    name: String,
}

/// The bounds of the mirror and of a version, as written: each at most its default, which D115 sets.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct BoundsFile {
    services: Option<usize>,
    slices: Option<usize>,
    namespaces: Option<usize>,
    endpoints: Option<usize>,
    records: Option<usize>,
    records_per_service: Option<usize>,
}

/// `pods:`, as written.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum PodsFile {
    Insecure,
    Disabled,
}

/// The cluster domain of `zones`, the zones of the `authoritative` stage `stage`, each its apex, its `kubernetes:`
/// and whether it has a `transfer` list; `None` when none has a `kubernetes:` written.
///
/// # Errors
///
/// Two cluster domains; a reverse zone with another setting, or whose `reverse_of` is no cluster domain of the
/// stage; a setting out of its range, a namespace or a label Kubernetes refuses, both `namespaces` and
/// `namespace_labels`; settings [`Settings::validate`] refuses.
pub(super) fn cluster<'a>(
    stage: &str,
    zones: impl Iterator<Item = (&'a Name<'static>, &'a KubernetesFile, bool)> + Clone,
) -> anyhow::Result<Option<ClusterDomain>> {
    let mut clusters = (zones.clone()).filter(|(_, file, _)| file.reverse_of.is_none());
    let Some((apex, file, _)) = clusters.next() else {
        if let Some((apex, file, _)) = zones.clone().next() {
            let of = file.reverse_of.as_ref().map(|of| &of.0);
            bail!(
                "stage `{stage}`, zone `{apex}`: `reverse_of: {}` is no `kubernetes` zone of the stage",
                of.map_or_else(String::new, ToString::to_string)
            );
        }
        return Ok(None);
    };
    if let Some((other, _, _)) = clusters.next() {
        bail!("stage `{stage}`: two cluster domains, `{apex}` and `{other}`: one a process (D227)");
    }
    let mut settings = settings(apex.clone(), file)
        .with_context(|| format!("stage `{stage}`, zone `{apex}`: `kubernetes`"))?;
    let mut history = BTreeSet::new();
    for (zone, file, transfer) in zones {
        if transfer {
            history.insert(zone.clone());
        }
        let Some(of) = &file.reverse_of else {
            continue;
        };
        let context = || format!("stage `{stage}`, zone `{zone}`: `kubernetes`");
        ensure!(
            of.0 == *apex,
            "{}: `reverse_of: {}` is no `kubernetes` zone of the stage",
            context(),
            of.0
        );
        let KubernetesFile {
            reverse_of: _,
            ttl: None,
            namespaces: None,
            namespace_labels: None,
            labels: None,
            ns_service: None,
            bounds: None,
            pods: None,
            startup_timeout_ms: None,
        } = file
        else {
            bail!(
                "{}: a reverse zone takes only `reverse_of`, the cluster domain's settings are its",
                context()
            );
        };
        settings.reverse.push(zone.clone());
    }
    settings
        .validate()
        .with_context(|| format!("stage `{stage}`, zone `{apex}`: `kubernetes`"))?;
    let startup_timeout = match file.startup_timeout_ms.unwrap_or(STARTUP_TIMEOUT_MS) {
        0 => None,
        ms => Some(Duration::from_millis(ms)),
    };
    Ok(Some(ClusterDomain {
        settings,
        pods: match file.pods.unwrap_or(PodsFile::Insecure) {
            PodsFile::Insecure => Pods::Insecure,
            PodsFile::Disabled => Pods::Disabled,
        },
        startup_timeout,
        history,
    }))
}

/// The settings of the cluster domain `zone`, `file` its `kubernetes:`; no reverse zone yet.
fn settings(zone: Name<'static>, file: &KubernetesFile) -> anyhow::Result<Settings> {
    let mut settings = Settings::new(zone);
    if let Some(ttl) = file.ttl {
        settings.ttl = ZoneTtl::new(ttl)
            .with_context(|| format!("`ttl`: {ttl} is over {} s", ZoneTtl::MAX))?;
    }
    settings.namespaces = match (&file.namespaces, &file.namespace_labels) {
        (None, None) => Namespaces::All,
        (Some(listed), None) => {
            ensure!(!listed.is_empty(), "`namespaces` is empty");
            Namespaces::Listed(
                (listed.iter())
                    .map(|name| label(name, "namespaces"))
                    .collect::<anyhow::Result<_>>()?,
            )
        }
        (None, Some(labels)) => {
            Namespaces::Labelled(Selector::new(labels.clone()).context("`namespace_labels`")?)
        }
        (Some(_), Some(_)) => bail!("give one of `namespaces` and `namespace_labels`"),
    };
    if let Some(labels) = &file.labels {
        settings.labels = Selector::new(labels.clone()).context("`labels`")?;
    }
    if let Some(service) = &file.ns_service {
        settings.ns_service = Some(ServiceKey {
            namespace: label(&service.namespace, "ns_service")?,
            name: label(&service.name, "ns_service")?,
        });
    }
    if let Some(bounds) = &file.bounds {
        settings.bounds = self::bounds(bounds)?;
    }
    if let Some(ms) = file.startup_timeout_ms {
        ensure!(
            ms <= MAX_STARTUP_TIMEOUT_MS,
            "`startup_timeout_ms`: {ms} is over {MAX_STARTUP_TIMEOUT_MS}"
        );
    }
    Ok(settings)
}

/// `text`, a namespace or a name of `setting`, as a label.
fn label(text: &str, setting: &str) -> anyhow::Result<Label> {
    text.parse()
        .with_context(|| format!("`{setting}`: `{text}`"))
}

/// The bounds `file` writes, each from 1 to its default.
fn bounds(file: &BoundsFile) -> anyhow::Result<Bounds> {
    let defaults = Bounds::default();
    let bound = |written: Option<usize>, default: usize, setting: &str| {
        let Some(written) = written else {
            return Ok(default);
        };
        ensure!(
            (1..=default).contains(&written),
            "`bounds`: `{setting}` is {written}, out of 1 to {default}"
        );
        Ok(written)
    };
    Ok(Bounds {
        services: bound(file.services, defaults.services, "services")?,
        slices: bound(file.slices, defaults.slices, "slices")?,
        namespaces: bound(file.namespaces, defaults.namespaces, "namespaces")?,
        endpoints: bound(file.endpoints, defaults.endpoints, "endpoints")?,
        records: bound(file.records, defaults.records, "records")?,
        records_per_service: bound(
            file.records_per_service,
            defaults.records_per_service,
            "records_per_service",
        )?,
    })
}
