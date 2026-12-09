//! The thread `dedensd-kubernetes`: one tokio runtime of a thread, one kube-runtime `watcher` per resource on one
//! client, each event mapped and sent on the channel (D226).
//!
//! kube-rs's defaults stand: lists of 500 objects a page, bookmarks, a watch resumed from its last
//! `resourceVersion` when its stream ends or is cut, a `410 Gone` (status or `ERROR` event) relisted whole, any
//! failure retried after kube-rs's `DefaultBackoff` (800 ms doubled to 30 s, jittered: client-go's reflector).
//! Not `default_backoff()`: it resets on any event, and kube-rs hands an `Init` over before each try of a list, so a
//! list refused again and again would be tried every 800 ms; the backoff here resets when a list is whole or a
//! change comes. The in-cluster token is read again every minute, the CA file too; a request refused (401, 403) is a
//! failure, retried as the others. A panic of a watch is caught, logged by the panic hook (D121), counted and the
//! watch started again, with a list, after the same backoff.

use std::fmt::Debug;
use std::io;
use std::panic::AssertUnwindSafe;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use dedens_kubernetes::{EndpointSlice, Namespace, Refusal, Service};
use flume::Sender;
use futures_util::{FutureExt, StreamExt, future};
use k8s_openapi::api::core::v1 as core;
use k8s_openapi::api::discovery::v1 as discovery;
use kube::runtime::utils::Backoff as _;
use kube::runtime::watcher as watch_stream;
use kube::runtime::watcher::{self, DefaultBackoff};
use kube::{Api, Client};
use serde::de::DeserializeOwned;

use super::{
    CLIENT_FAILURES, DROPPED, EVENTS, Event, FAILURES, Object, REFUSALS, RELISTS, Resource,
    Selectors,
};

/// The events a channel holds before a watch waits for its reader: two pages of a list.
pub const CHANNEL: usize = 1000;

/// The longest wait of [`DefaultBackoff`], should it ever end.
const BACKOFF_MAX: Duration = Duration::from_secs(30);

/// Starts the thread `dedensd-kubernetes`: a client made from what `resolve` gives, retried after a backoff until
/// one is, then the three watches, each until `events` has no reader. `resolve` runs on the thread, after the drop
/// (D122): the files it reads are read as `user`.
///
/// # Errors
///
/// The runtime or the thread could not be made.
pub fn watch<R>(
    resolve: R,
    selectors: Selectors,
    events: Sender<Event>,
) -> io::Result<JoinHandle<()>>
where
    R: AsyncFn() -> anyhow::Result<kube::Config> + Send + 'static,
{
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    thread::Builder::new()
        .name("dedensd-kubernetes".to_owned())
        .spawn(move || {
            runtime.block_on(async {
                let Some(client) = connect(resolve).await else {
                    return;
                };
                let labels = selectors.labels.as_deref();
                future::join3(
                    supervise::<core::Service>(&client, labels, &events),
                    supervise::<discovery::EndpointSlice>(&client, labels, &events),
                    supervise::<core::Namespace>(
                        &client,
                        selectors.namespace_labels.as_deref(),
                        &events,
                    ),
                )
                .await;
            });
        })
}

/// A client of what `resolve` gives, each failure warned of, counted and retried after a backoff.
async fn connect<R: AsyncFn() -> anyhow::Result<kube::Config>>(resolve: R) -> Option<Client> {
    let mut backoff = DefaultBackoff::default();
    loop {
        let made = match resolve().await {
            Ok(config) => Client::try_from(config).map_err(anyhow::Error::from),
            Err(error) => Err(error),
        };
        match made {
            Ok(client) => return Some(client),
            Err(error) => {
                metrics::counter!(CLIENT_FAILURES).increment(1);
                let wait = backoff.next().unwrap_or(BACKOFF_MAX);
                tracing::warn!(
                    error = format!("{error:#}"),
                    ?wait,
                    "no Kubernetes API client"
                );
                tokio::time::sleep(wait).await;
            }
        }
    }
}

/// A k8s-openapi type watched, and its mapping by `dedens-kubernetes`.
trait Watched:
    kube::Resource<DynamicType = ()> + Clone + DeserializeOwned + Debug + Send + 'static
{
    const RESOURCE: Resource;

    /// The object, or why it is refused.
    fn map(&self) -> Result<Object, Refusal>;
}

impl Watched for core::Service {
    const RESOURCE: Resource = Resource::Services;

    fn map(&self) -> Result<Object, Refusal> {
        Service::try_from(self).map(Object::Service)
    }
}

impl Watched for discovery::EndpointSlice {
    const RESOURCE: Resource = Resource::EndpointSlices;

    fn map(&self) -> Result<Object, Refusal> {
        EndpointSlice::try_from(self).map(Object::EndpointSlice)
    }
}

impl Watched for core::Namespace {
    const RESOURCE: Resource = Resource::Namespaces;

    fn map(&self) -> Result<Object, Refusal> {
        Namespace::try_from(self).map(Object::Namespace)
    }
}

/// [`follow`] of `K`, started again after a backoff each time it panics, until `events` has no reader.
async fn supervise<K: Watched>(client: &Client, labels: Option<&str>, events: &Sender<Event>) {
    let mut backoff = DefaultBackoff::default();
    while AssertUnwindSafe(follow::<K>(client, labels, events))
        .catch_unwind()
        .await
        .is_err()
    {
        metrics::counter!(FAILURES, "resource" => K::RESOURCE.as_str()).increment(1);
        let wait = backoff.next().unwrap_or(BACKOFF_MAX);
        tracing::error!(
            resource = K::RESOURCE.as_str(),
            ?wait,
            "the Kubernetes watch panicked: listing again"
        );
        tokio::time::sleep(wait).await;
    }
}

/// The watch of `K` selected by `labels`: each event mapped and sent, each failure warned of and counted, until
/// `events` has no reader.
async fn follow<K: Watched>(client: &Client, labels: Option<&str>, events: &Sender<Event>) {
    let resource = K::RESOURCE.as_str();
    let mut config = watcher::Config::default();
    if let Some(labels) = labels {
        config = config.labels(labels);
    }
    let mut stream = std::pin::pin!(watch_stream(Api::<K>::all(client.clone()), config));
    let mut backoff = DefaultBackoff::default();
    // kube-rs hands an `Init` over before each try of a list; `lists` counts those done.
    let (mut lists, mut listed) = (0_u64, 0_usize);
    while let Some(item) = stream.next().await {
        let event = match item {
            Err(error) => {
                metrics::counter!(FAILURES, "resource" => resource).increment(1);
                let wait = backoff.next().unwrap_or(BACKOFF_MAX);
                tracing::warn!(resource, %error, ?wait, "Kubernetes watch failed");
                tokio::time::sleep(wait).await;
                continue;
            }
            Ok(watcher::Event::Init) => {
                listed = 0;
                Event::Init(K::RESOURCE)
            }
            Ok(watcher::Event::InitApply(object)) => {
                listed += 1;
                mapped(&object, "list", Event::Apply)
            }
            Ok(watcher::Event::InitDone) => {
                if lists > 0 {
                    metrics::counter!(RELISTS, "resource" => resource).increment(1);
                }
                lists += 1;
                backoff.reset();
                tracing::info!(resource, objects = listed, "Kubernetes list done");
                Event::InitDone(K::RESOURCE)
            }
            Ok(watcher::Event::Apply(object)) => {
                backoff.reset();
                mapped(&object, "apply", Event::Apply)
            }
            Ok(watcher::Event::Delete(object)) => {
                backoff.reset();
                mapped(&object, "delete", Event::Delete)
            }
        };
        tracing::debug!(?event, "Kubernetes event");
        if events.send_async(event).await.is_err() {
            return;
        }
    }
}

/// `object` mapped into the event `wrap` makes, counted under `kind`; its refusal, or the endpoints and ports of a
/// slice dropped, counted.
fn mapped<K: Watched>(object: &K, kind: &'static str, wrap: fn(Object) -> Event) -> Event {
    let resource = K::RESOURCE.as_str();
    metrics::counter!(EVENTS, "resource" => resource, "kind" => kind).increment(1);
    match object.map() {
        Ok(object) => {
            if let Object::EndpointSlice(slice) = &object {
                for invalid in slice.dropped() {
                    metrics::counter!(DROPPED, "reason" => invalid.as_str()).increment(1);
                }
            }
            wrap(object)
        }
        Err(refusal) => {
            metrics::counter!(REFUSALS, "resource" => resource, "reason" => refusal.reason().as_str())
                .increment(1);
            tracing::warn!(resource, %refusal, "Kubernetes object refused");
            Event::Refused(K::RESOURCE, refusal)
        }
    }
}
