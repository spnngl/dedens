//! The thread `dedensd-kubernetes-watch`: one tokio runtime of a thread, one kube-runtime `watcher` per resource on one
//! client, each list buffered whole and each change mapped, then sent on the channel (D226).
//!
//! kube-rs's defaults stand: lists of 500 objects a page, bookmarks, a watch resumed from its last
//! `resourceVersion` when its stream ends or is cut, any failure retried after kube-rs's `DefaultBackoff` (800 ms
//! doubled to 30 s, jittered: client-go's reflector). Not `default_backoff()`: it resets on any event, and kube-rs
//! hands an `Init` over before each try of a list, so a list refused again and again would be tried every 800 ms; the
//! backoff here resets when a change comes, not when a list is whole, so a watch that is gone again as soon as its
//! list is done is not relisted every 800 ms. A `410 Gone` (`ERROR` event, or status of a watch start) is relisted
//! whole, from the most recent version: `resourceVersion` unset, a consistent read, as client-go does after an
//! expiry. That is kube-rs's `ListSemantic` default, not set here (a stale watch cache's `0` could answer with the
//! version that just expired); the 410 tests pin it. The in-cluster token is read again every minute, the CA file
//! too; a request refused (401, 403) is a failure, retried as the others. A panic of a watch is caught, logged by the
//! panic hook (D121), counted and the watch started again, with a list, after the same backoff.
//!
//! Every wait ends the thread when the channel has no reader: a failed watch or client after each backoff, a watch
//! waiting on the API server within [`READER_CHECK`], and a list between two of its objects.

use std::fmt::Debug;
use std::io;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use dedens_kubernetes::{
    Change, EndpointSlice, Event, List, Namespace, Refusal, Selector, Service,
};
use flume::Sender;
use futures_util::{FutureExt, StreamExt, future};
use k8s_openapi::api::core::v1 as core;
use k8s_openapi::api::discovery::v1 as discovery;
use kube::runtime::utils::Backoff as _;
use kube::runtime::watcher as watch_stream;
use kube::runtime::watcher::{self, DefaultBackoff};
use kube::{Api, Client};
use serde::de::DeserializeOwned;

use super::{CLIENT_FAILURES, EVENTS, FAILURES, REFUSALS, RELISTS, Relists, Resource, Watched};

/// The messages a channel holds before a watch waits for its reader: a list is one, however many objects it holds,
/// and so is each change. A thousand changes are what a reader that debounces (step 08) falls behind by in a
/// rollout of hundreds of `EndpointSlices`.
pub const CHANNEL: usize = 1000;

/// How often a watch waiting on the API server looks whether the channel still has a reader: a resource that does
/// not change (Namespaces, a narrow `labelSelector`) sends nothing for as long as the API server keeps the watch.
const READER_CHECK: Duration = Duration::from_secs(1);

/// The longest wait of [`DefaultBackoff`], should it ever end.
const BACKOFF_MAX: Duration = Duration::from_secs(30);

/// Starts the thread `dedensd-kubernetes-watch`: a client made from what `resolve` gives, retried after a backoff
/// until one is, then the three watches, each until `events` has no reader. `resolve` runs on the thread, after the
/// drop (D122): the files it reads are read as `user`. The Services and `EndpointSlices` are those `labels` selects,
/// the Namespaces those `namespace_labels` does (D225's filters, each the `labelSelector` of its requests, none when
/// empty); a watch lists again when `relists` asks it.
///
/// # Errors
///
/// The runtime or the thread could not be made.
pub fn watch<R>(
    resolve: R,
    labels: Selector,
    namespace_labels: Selector,
    relists: Arc<Relists>,
    events: Sender<Watched>,
) -> io::Result<JoinHandle<()>>
where
    R: AsyncFn() -> anyhow::Result<kube::Config> + Send + 'static,
{
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    thread::Builder::new()
        .name("dedensd-kubernetes-watch".to_owned())
        .spawn(move || {
            runtime.block_on(async {
                let Some(client) = connect(resolve, &events).await else {
                    return;
                };
                let watch = Watch {
                    client: &client,
                    relists: &relists,
                    events: &events,
                };
                future::join3(
                    supervise::<core::Service>(watch, &labels),
                    supervise::<discovery::EndpointSlice>(watch, &labels),
                    supervise::<core::Namespace>(watch, &namespace_labels),
                )
                .await;
            });
        })
}

/// What the three watches share.
#[derive(Clone, Copy)]
struct Watch<'a> {
    client: &'a Client,
    relists: &'a Relists,
    events: &'a Sender<Watched>,
}

/// Waits `wait`, then says whether `events` still has a reader.
async fn pause(wait: Duration, events: &Sender<Watched>) -> bool {
    tokio::time::sleep(wait).await;
    !events.is_disconnected()
}

/// A client of what `resolve` gives, each failure warned of, counted and retried after a backoff; none when `events`
/// has no reader any more.
async fn connect<R: AsyncFn() -> anyhow::Result<kube::Config>>(
    resolve: R,
    events: &Sender<Watched>,
) -> Option<Client> {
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
                if !pause(wait, events).await {
                    return None;
                }
            }
        }
    }
}

/// A k8s-openapi type watched, and its mapping by `dedens-kubernetes`.
trait Kind:
    kube::Resource<DynamicType = ()> + Clone + DeserializeOwned + Debug + Send + 'static
{
    const RESOURCE: Resource;

    /// What `dedens-kubernetes` maps it to.
    type Mapped;

    /// The object mapped, or why it is refused.
    fn map(&self) -> Result<Self::Mapped, Refusal>;

    /// A whole list of the resource.
    fn list(objects: Vec<Self::Mapped>) -> List;

    /// A change to an object of the resource.
    fn change(change: Change<Self::Mapped>) -> Event;
}

impl Kind for core::Service {
    const RESOURCE: Resource = Resource::Services;
    type Mapped = Service;

    fn map(&self) -> Result<Service, Refusal> {
        Service::try_from(self)
    }

    fn list(objects: Vec<Service>) -> List {
        List::Services(objects)
    }

    fn change(change: Change<Service>) -> Event {
        Event::Service(change)
    }
}

impl Kind for discovery::EndpointSlice {
    const RESOURCE: Resource = Resource::EndpointSlices;
    type Mapped = EndpointSlice;

    fn map(&self) -> Result<EndpointSlice, Refusal> {
        EndpointSlice::try_from(self)
    }

    fn list(objects: Vec<EndpointSlice>) -> List {
        List::Slices(objects)
    }

    fn change(change: Change<EndpointSlice>) -> Event {
        Event::Slice(change)
    }
}

impl Kind for core::Namespace {
    const RESOURCE: Resource = Resource::Namespaces;
    type Mapped = Namespace;

    fn map(&self) -> Result<Namespace, Refusal> {
        Namespace::try_from(self)
    }

    fn list(objects: Vec<Namespace>) -> List {
        List::Namespaces(objects)
    }

    fn change(change: Change<Namespace>) -> Event {
        Event::Namespace(change)
    }
}

/// What a watch counts, kept across its restarts: the lists it has done, and the objects of the one in progress.
#[derive(Debug, Default)]
struct Progress {
    lists: u64,
    listed: usize,
}

impl Progress {
    /// A list starts (kube-rs hands an `Init` over before each try of a list): no object of it yet.
    fn start(&mut self) {
        self.listed = 0;
    }

    /// An object of the list in progress came, refused or not.
    fn object(&mut self) {
        self.listed += 1;
    }

    /// The list is whole: whether it is a relist, a list done before.
    fn done(&mut self) -> bool {
        let relist = self.lists > 0;
        self.lists += 1;
        relist
    }
}

/// [`follow`] of `K`, started again after a backoff each time it panics, until `events` has no reader.
async fn supervise<K: Kind>(watch: Watch<'_>, labels: &Selector) {
    restarting(K::RESOURCE, watch.events, async |progress| {
        follow::<K>(watch, labels, progress).await;
    })
    .await;
}

/// `run` with a [`Progress`] it keeps, started again after a backoff each time it panics: the panic is counted
/// under `resource` and logged (by the panic hook too), as the watch it ended is a failure. Ends when `run` does, or
/// when `events` has no reader after a backoff.
async fn restarting(
    resource: Resource,
    events: &Sender<Watched>,
    mut run: impl AsyncFnMut(&mut Progress),
) {
    let mut backoff = DefaultBackoff::default();
    let mut progress = Progress::default();
    while AssertUnwindSafe(run(&mut progress))
        .catch_unwind()
        .await
        .is_err()
    {
        metrics::counter!(FAILURES, "resource" => resource.as_str()).increment(1);
        let wait = backoff.next().unwrap_or(BACKOFF_MAX);
        tracing::error!(
            resource = resource.as_str(),
            ?wait,
            "the Kubernetes watch panicked: listing again"
        );
        if !pause(wait, events).await {
            return;
        }
    }
}

/// Whether `error` is the API server answering a watch start with HTTP 410: kube-rs retries it from the same
/// `resourceVersion`, for ever (`kube-runtime/src/watcher.rs`, `State::InitListed`), so the list is to start again.
/// An `ERROR` event of a watch it relists on its own.
fn gone_at_start(error: &watcher::Error) -> bool {
    matches!(
        error,
        watcher::Error::WatchStartFailed(kube::Error::Api(status)) if status.code == 410
    )
}

/// The watch of `K` selected by `labels`: each list buffered and sent whole, each change mapped and sent, each
/// failure warned of and counted, until `events` has no reader (looked at every [`READER_CHECK`] of a wait, and
/// before each item, so a long list too); listed again from the start when `relists` asks, looked at as often.
async fn follow<K: Kind>(watch: Watch<'_>, labels: &Selector, progress: &mut Progress) {
    let Watch {
        client,
        relists,
        events,
    } = watch;
    let resource = K::RESOURCE.as_str();
    let mut config = watcher::Config::default();
    if !labels.is_empty() {
        config = config.labels(&labels.to_string());
    }
    let watching = || watch_stream(Api::<K>::all(client.clone()), config.clone());
    let mut stream = std::pin::pin!(watching());
    let mut backoff = DefaultBackoff::default();
    // The objects of the list in progress: a new `Init` drops what a list that failed left.
    let mut list: Option<Vec<K::Mapped>> = None;
    loop {
        if events.is_disconnected() {
            return;
        }
        if relists.take(K::RESOURCE) {
            tracing::info!(resource, "Kubernetes list asked again");
            list = None;
            stream.set(watching());
        }
        // Dropping the wait is safe: kube-rs's watcher is an `unfold`, which keeps its state across polls.
        let item = match tokio::time::timeout(READER_CHECK, stream.next()).await {
            Ok(Some(item)) => item,
            Ok(None) => return,
            Err(_) => continue,
        };
        let message = match item {
            Err(error) => {
                metrics::counter!(FAILURES, "resource" => resource).increment(1);
                let wait = backoff.next().unwrap_or(BACKOFF_MAX);
                tracing::warn!(resource, %error, ?wait, "Kubernetes watch failed");
                if !pause(wait, events).await {
                    return;
                }
                if gone_at_start(&error) {
                    stream.set(watching());
                }
                continue;
            }
            Ok(watcher::Event::Init) => {
                progress.start();
                list = Some(Vec::new());
                continue;
            }
            Ok(watcher::Event::InitApply(object)) => {
                progress.object();
                match mapped(&object, "list") {
                    Ok(object) => list.get_or_insert_with(Vec::new).push(object),
                    // Not an event of its own: the list holds nothing for the mirror to drop.
                    Err(refusal) => {
                        tracing::debug!(resource, %refusal, "Kubernetes object refused in a list");
                    }
                }
                continue;
            }
            Ok(watcher::Event::InitDone) => {
                // kube-rs hands an `Init` over before every list: a list done without one is not ours to send, as
                // an empty one would make the mirror drop the resource.
                let Some(objects) = list.take() else {
                    tracing::warn!(resource, "Kubernetes list done without its start: dropped");
                    continue;
                };
                if progress.done() {
                    metrics::counter!(RELISTS, "resource" => resource).increment(1);
                }
                tracing::info!(resource, objects = progress.listed, "Kubernetes list done");
                Watched::List(K::list(objects))
            }
            Ok(watcher::Event::Apply(object)) => {
                backoff.reset();
                changed(&object, "apply", Change::Applied)
            }
            Ok(watcher::Event::Delete(object)) => {
                backoff.reset();
                changed(&object, "delete", Change::Deleted)
            }
        };
        tracing::debug!(?message, "Kubernetes message");
        if events.send_async(message).await.is_err() {
            return;
        }
    }
}

/// `object` mapped and counted under `kind`; its refusal counted.
fn mapped<K: Kind>(object: &K, kind: &'static str) -> Result<K::Mapped, Refusal> {
    let resource = K::RESOURCE.as_str();
    metrics::counter!(EVENTS, "resource" => resource, "kind" => kind).increment(1);
    object.map().inspect_err(|refusal| {
        metrics::counter!(REFUSALS, "resource" => resource, "reason" => refusal.reason().as_str())
            .increment(1);
    })
}

/// The change to `object` that `wrap` makes of it, or its refusal, warned of.
fn changed<K: Kind>(
    object: &K,
    kind: &'static str,
    wrap: fn(K::Mapped) -> Change<K::Mapped>,
) -> Watched {
    let change = match mapped(object, kind) {
        Ok(object) => wrap(object),
        Err(refusal) => {
            tracing::warn!(resource = K::RESOURCE.as_str(), %refusal, "Kubernetes object refused");
            Change::Refused(refusal)
        }
    };
    Watched::Event(K::change(change))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Instant;

    use kube::core::Status;
    use metrics_util::debugging::{DebugValue, DebuggingRecorder};

    use super::*;

    /// A current-thread runtime, as the thread's.
    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime")
    }

    /// The first list is not a relist, every later one is, and the objects count from each `Init`.
    #[test]
    fn progress_counts_lists_and_the_objects_of_each() {
        let mut progress = Progress::default();
        progress.start();
        progress.object();
        progress.object();
        assert_eq!(progress.listed, 2);
        assert!(!progress.done());
        progress.start();
        assert_eq!(progress.listed, 0);
        progress.object();
        assert_eq!(progress.listed, 1);
        assert!(progress.done());
        assert!(progress.done());
    }

    /// A pause says whether the channel has a reader at its end, not before.
    #[test]
    fn a_pause_says_whether_the_channel_has_a_reader() {
        let (sender, receiver) = flume::bounded::<Watched>(1);
        runtime().block_on(async {
            assert!(pause(Duration::ZERO, &sender).await);
            drop(receiver);
            assert!(!pause(Duration::ZERO, &sender).await);
        });
    }

    /// A watch that panics is started again with the progress it had, counted as a failure of its resource; one
    /// that returns ends it.
    #[test]
    fn a_watch_that_panics_is_started_again_and_keeps_its_progress() {
        let (sender, _receiver) = flume::bounded::<Watched>(1);
        let runs = AtomicUsize::new(0);
        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        metrics::with_local_recorder(&recorder, || {
            runtime().block_on(restarting(
                Resource::Services,
                &sender,
                async |progress| match runs.fetch_add(1, Ordering::Relaxed) {
                    0 => {
                        assert!(!progress.done(), "the first list");
                        panic!("a bug");
                    }
                    _ => assert!(progress.done(), "a relist: the progress was kept"),
                },
            ));
        });
        assert_eq!(runs.load(Ordering::Relaxed), 2);
        let failures: Vec<_> = (snapshotter.snapshot().into_vec().into_iter())
            .filter(|(key, ..)| key.key().name() == FAILURES)
            .map(|(key, _, _, value)| {
                let labels: Vec<_> = key.key().labels().map(|l| l.value().to_owned()).collect();
                (labels, value)
            })
            .collect();
        assert_eq!(
            failures,
            [(vec!["services".to_owned()], DebugValue::Counter(1))]
        );
    }

    /// A watch that keeps panicking ends, after its backoff, once the channel has no reader: it is not started again.
    #[test]
    fn a_watch_that_panics_ends_when_the_channel_has_no_reader() {
        let (sender, receiver) = flume::bounded::<Watched>(1);
        drop(receiver);
        let runs = AtomicUsize::new(0);
        let start = Instant::now();
        runtime().block_on(restarting(Resource::Namespaces, &sender, async |_| {
            runs.fetch_add(1, Ordering::Relaxed);
            panic!("a bug");
        }));
        assert_eq!(runs.load(Ordering::Relaxed), 1);
        assert!(start.elapsed() < BACKOFF_MAX);
    }

    /// Only a watch start answered with 410 is relisted; a 401 or any other failure is retried as it is.
    #[test]
    fn only_a_watch_start_gone_is_relisted() {
        let api = |code| {
            kube::Error::Api(
                Status::failure("an error", "Reason")
                    .with_code(code)
                    .boxed(),
            )
        };
        assert!(gone_at_start(&watcher::Error::WatchStartFailed(api(410))));
        assert!(!gone_at_start(&watcher::Error::WatchStartFailed(api(401))));
        assert!(!gone_at_start(&watcher::Error::WatchFailed(api(410))));
        assert!(!gone_at_start(&watcher::Error::InitialListFailed(api(410))));
        assert!(!gone_at_start(&watcher::Error::NoResourceVersion));
    }
}
