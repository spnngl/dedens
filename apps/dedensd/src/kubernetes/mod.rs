//! The watches of the Kubernetes API (D226): kube-runtime's `watcher` follows the Services, `EndpointSlices` and
//! Namespaces of a cluster on the thread `dedensd-kubernetes`, a current-thread tokio runtime of its own beside
//! compio's, and hands what it maps by `dedens-kubernetes` (D223) over a channel as a [`Watched`]: each list whole,
//! then each change. Building the names from them is the mirror's (step 06), starting the thread and reading its
//! channel the zone source's (step 08): the start only resolves the connection, to fail early (`check`).
//!
//! The connection is `kubernetes:` of the configuration ([`Source`]): kube-rs's `Config::infer()` (a kubeconfig at
//! `KUBECONFIG` or `~/.kube/config`, else in-cluster: `KUBERNETES_SERVICE_HOST` and `KUBERNETES_SERVICE_PORT`, the
//! ServiceAccount's token and CA under `/var/run/secrets/kubernetes.io/serviceaccount/`; a kubeconfig wins over the
//! ServiceAccount), or the kubeconfig and context written there. A configured CA is alone trusted; a kubeconfig's
//! `insecure-skip-tls-verify` and a proxy are refused.
//!
//! Run against a kind cluster from a laptop (outside the gate, `kubectl` on the `PATH`): the test lists each
//! resource, watches a Service it creates and deletes, then 1000 Services it adds in the namespace `dedens-load`, and
//! prints the resident set before the watches, idle and loaded, as `docs/benchmarks.md` records it.
//!
//! ```sh
//! just kind-up 1.37
//! KUBECONFIG="$PWD/target/kind/kubeconfig" cargo test --release -p dedensd --test tests -- --ignored \
//!     kubernetes_client::kind --nocapture
//! just kind-down
//! ```

mod client;

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, ensure};
use dedens_kubernetes::{EndpointSlice, Namespace, Refusal, Service};
use kube::config::{KubeConfigOptions, Kubeconfig};
use serde::Deserialize;

pub use self::client::{CHANNEL, watch};

/// Objects a watch received, each kind counted: `resource`, and `kind` one of `list` (an object of a list), `apply`
/// and `delete`.
const EVENTS: &str = "dedensd_kubernetes_events_total";
/// Lists done by a watch after its first, `resource` labelled: after a `410 Gone`, or a watch that failed.
const RELISTS: &str = "dedensd_kubernetes_relists_total";
/// Requests of a watch that failed, `resource` labelled, and its panics: each retried after a backoff.
const FAILURES: &str = "dedensd_kubernetes_failures_total";
/// Objects `dedens-kubernetes` refused whole, `resource` and `reason` (`Invalid::as_str`) labelled.
const REFUSALS: &str = "dedensd_kubernetes_refusals_total";
/// Clients that could not be made: the configuration resolved again after the drop, its files read as `user`.
const CLIENT_FAILURES: &str = "dedensd_kubernetes_client_failures_total";

/// Describes the metrics of the watches.
pub(crate) fn describe() {
    metrics::describe_counter!(
        EVENTS,
        "Kubernetes objects received by the watches, by resource and kind"
    );
    metrics::describe_counter!(RELISTS, "Kubernetes lists done again, by resource");
    metrics::describe_counter!(
        FAILURES,
        "Kubernetes watch requests failed and watches that panicked, by resource"
    );
    metrics::describe_counter!(
        REFUSALS,
        "Kubernetes objects refused, by resource and reason"
    );
    metrics::describe_counter!(CLIENT_FAILURES, "Kubernetes API clients not made");
}

/// `kubernetes:` of the configuration: where the API server and the credentials are (D226). Fixed at start.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    /// A kubeconfig file, instead of `KUBECONFIG` or `~/.kube/config`; never in-cluster then.
    pub kubeconfig: Option<PathBuf>,
    /// A context of the kubeconfig, instead of its `current-context`; never in-cluster then.
    pub context: Option<String>,
}

impl Source {
    /// The connection: `Config::infer()` when nothing is written, else the kubeconfig and context written. Reads
    /// the kubeconfig and the files it names, or the in-cluster token and CA; runs no exec plugin (the client does).
    /// A connection silent for [`READ_TIMEOUT`] fails, a list's included: kube-rs bounds only its watches.
    ///
    /// # Errors
    ///
    /// No kubeconfig and no in-cluster environment, a file that cannot be read or parsed, an unknown context; a
    /// cluster with `insecure-skip-tls-verify` or a proxy (kube-rs is built without one).
    pub async fn resolve(&self) -> anyhow::Result<kube::Config> {
        let mut config = if self.kubeconfig.is_none() && self.context.is_none() {
            kube::Config::infer().await?
        } else {
            let options = KubeConfigOptions {
                context: self.context.clone(),
                ..KubeConfigOptions::default()
            };
            match &self.kubeconfig {
                Some(path) => {
                    let file = Kubeconfig::read_from(path)
                        .with_context(|| format!("kubeconfig `{}`", path.display()))?;
                    kube::Config::from_custom_kubeconfig(file, &options).await?
                }
                None => kube::Config::from_kubeconfig(&options).await?,
            }
        };
        ensure!(
            !config.accept_invalid_certs,
            "the Kubernetes API server's certificate must be checked: `insecure-skip-tls-verify` is refused"
        );
        ensure!(
            config.proxy_url.is_none(),
            "the Kubernetes API server is reached without a proxy: `proxy-url` and `HTTPS_PROXY` are refused"
        );
        config.read_timeout = Some(READ_TIMEOUT);
        // kube-rs's advice with a read timeout: a pooled connection's idle time (up to 90 s) does not count in it.
        config.reset_reader_on_write = true;
        Ok(config)
    }
}

/// How long a connection may stay silent before it fails: above the 290 s after which the API server closes a
/// watch (kube-rs's default), so a quiet watch ends there first. A hung list is what it is for: kube-rs sets no
/// timeout on a list, and a connection the API server's failover left half-open would hold its resource for ever,
/// with no log and no metric.
const READ_TIMEOUT: Duration = Duration::from_secs(300);

/// The start's check, as `user` after the drop (D122; as the invoking user by `validate`): the connection resolved
/// and a client made, which reads the CA, the token and the client key, and runs an exec plugin. No request is
/// sent; the watch thread does it all again. The plugin has no time limit and this process's standard input
/// (unless its `interactiveMode` is `Never`), and on the thread it blocks the runtime, stalling the three watches
/// at each token refresh (D226).
///
/// # Errors
///
/// As [`Source::resolve`]; a CA, client certificate or key that does not parse, an exec plugin that fails.
pub(crate) fn check(source: &Source) -> anyhow::Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let config = source.resolve().await?;
        kube::Client::try_from(config)?;
        Ok(())
    })
}

/// What a watch selects: 06's filters, as label selectors of the API (`key=value,...`). None: everything. Strings,
/// unchecked, until step 08 takes 06's validated `Selector` (its `Display` is this text).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Selectors {
    /// The `labelSelector` of the Services and `EndpointSlices` watches (06's `labels`).
    pub labels: Option<String>,
    /// The `labelSelector` of the Namespaces watch (06's `namespace_labels`).
    pub namespace_labels: Option<String>,
}

/// A resource watched.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Resource {
    /// `core/v1` Services.
    Services,
    /// `discovery.k8s.io/v1` `EndpointSlices`.
    EndpointSlices,
    /// `core/v1` Namespaces.
    Namespaces,
}

impl Resource {
    /// Its name, for logs and metric labels.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Services => "services",
            Self::EndpointSlices => "endpointslices",
            Self::Namespaces => "namespaces",
        }
    }
}

/// What a watch hands over, in the order of its resource; the resources are not ordered among themselves. Shaped
/// for step 08 to map one to one onto the mirror's (`dedens_kubernetes::mirror`, step 06): [`Listed`] is its `List`,
/// [`Changed`] its `Event` and [`Update`] its `Change`.
///
/// A resource's first message is its whole list, replacing what was held of it; each change follows. A list that
/// starts again (`410 Gone`, a watch failed) is sent whole again: what was held stays until it arrives. A list
/// that fails is never sent, nor part of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Watched {
    /// A list of a resource, whole.
    List(Listed),
    /// A change to an object of a resource, after its list.
    Change(Changed),
}

/// A resource's whole list: the objects `dedens-kubernetes` mapped. An object it refused is absent (counted), as
/// the list holds nothing for it to drop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Listed {
    /// The Services.
    Services(Vec<Service>),
    /// The `EndpointSlices`.
    Slices(Vec<EndpointSlice>),
    /// The Namespaces.
    Namespaces(Vec<Namespace>),
}

/// A change to an object of one of the three resources.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Changed {
    /// A Service.
    Service(Update<Service>),
    /// An `EndpointSlice`.
    Slice(Update<EndpointSlice>),
    /// A Namespace.
    Namespace(Update<Namespace>),
}

/// What happened to an object after its list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Update<T> {
    /// Added or modified: its version replaces the one held.
    Applied(T),
    /// Deleted, as it last was: the version held goes.
    Deleted(T),
    /// A version `dedens-kubernetes` refused (D223): what was held of its name goes, as no version of it is known
    /// good. Counted.
    Refused(Refusal),
}

#[cfg(test)]
mod tests {
    use metrics_util::debugging::DebuggingRecorder;

    use super::*;

    /// Each counter of the watches is described, through `describe` that `main` calls.
    #[test]
    fn each_counter_is_described() {
        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        let names = [EVENTS, RELISTS, FAILURES, REFUSALS, CLIENT_FAILURES];
        metrics::with_local_recorder(&recorder, || {
            describe();
            for name in names {
                metrics::counter!(name).increment(1);
            }
        });
        let mut described: Vec<_> = (snapshotter.snapshot().into_vec().into_iter())
            .filter(|(_, _, description, _)| description.is_some())
            .map(|(key, ..)| key.key().name().to_owned())
            .collect();
        described.sort();
        let mut expected = names.map(str::to_owned);
        expected.sort();
        assert_eq!(described, expected);
    }

    /// The start fails on a kubeconfig whose cluster skips the server certificate's check, or that is missing.
    #[test]
    fn check_refuses_an_unchecked_server_and_a_missing_kubeconfig() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("kubeconfig");
        std::fs::write(
            &path,
            "apiVersion: v1\nkind: Config\ncurrent-context: kind-dedens\n\
             clusters:\n- name: kind-dedens\n  cluster:\n    insecure-skip-tls-verify: true\n    \
             server: https://127.0.0.1:1\n\
             contexts:\n- name: kind-dedens\n  context:\n    cluster: kind-dedens\n    user: kind-dedens\n\
             users:\n- name: kind-dedens\n  user:\n    token: token\n",
        )
        .unwrap();
        let insecure = check(&Source {
            kubeconfig: Some(path),
            context: None,
        });
        assert!(
            insecure
                .unwrap_err()
                .to_string()
                .contains("insecure-skip-tls-verify")
        );
        let missing = check(&Source {
            kubeconfig: Some(dir.path().join("missing")),
            context: None,
        });
        assert!(missing.unwrap_err().to_string().contains("missing"));
    }
}
