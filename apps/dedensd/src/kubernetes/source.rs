//! The `kubernetes` zone source (D227): a zone entry's `kubernetes:` makes the cluster domain's zone and its reverse
//! zones of the watches (D226) and the mirror (D225), as a secondary zone is made of its transfers (D215).
//!
//! [`Kubernetes`], on the reload thread, starts the thread `dedensd-kubernetes` for the cluster domain configured, and
//! again, its lists made anew, when the mirror's [`Settings`] change; the `pods`, the `transfer` lists and the
//! `startup_timeout_ms` apply in place ([`Tuning`]; the `pods` at the reading, [`Held::generated`]). That thread
//! starts the watches, applies what they hand over to a [`Mirror`], debounces
//! ([`Debounce`](dedens_kubernetes::Debounce)), builds each version and leaves it in its [`Slot`], one place for the
//! newest, waking the reload thread ([`Wake::Cluster`]), which serves it as it serves a secondary zone's: the
//! configuration built again from the text last read (`Read::Last`). A version not taken when the next is built is
//! replaced, so the memory is the version served and one waiting, whatever the reload thread is busy with. A full
//! channel blocks the watches: the API server holds the rest.
//!
//! Before the first version the zones answer SERVFAIL with EDE 14, Not Ready (`with_not_ready`), and the readiness
//! gate [`GATE`] is closed. The first version is built once the three resources listed, or at the startup timeout
//! from what listed, as `CoreDNS` does (`plugin/kubernetes/setup.go`, 5 s), a warning naming the resources not
//! listed: with the Services not listed, none is, as an empty zone would deny every Service with NXDOMAIN. The gate
//! opens once a version built from the three lists serves. A watch lost keeps the last version served, the gate open:
//! a restart of the API server must not take the DNS down.
//!
//! Answered from a laptop, the kind cluster of `just kind-up` (`kubectl` on the `PATH`), with a configuration whose
//! `kubernetes:` names `target/kind/kubeconfig` and whose authoritative stage has `{name: cluster.local, kubernetes:
//! {}}`, listening on a port a laptop leaves free (macOS's mDNS holds 5353):
//!
//! ```sh
//! just kind-up 1.37
//! cargo run -p dedensd -- --config kind.yaml &    # listen: ['127.0.0.1:15353']
//! dig @127.0.0.1 -p 15353 kubernetes.default.svc.cluster.local
//! just kind-down
//! ```

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, PoisonError, Weak, mpsc};
use std::time::{Duration, Instant};
use std::{io, iter, thread};

use dedens_kubernetes::{
    BuildError, Hits, Label, LeftOut, List, Mirror, Namespaces, Next, Resources, Selector,
    Settings, next_serial,
};
use dedens_proto::{Name, Serial};
use dedens_server::{History, Pods};
use dedens_zone::Zone;
use flume::{Receiver, RecvTimeoutError};

use super::{CHANNEL, Relists, Resource, Source, Watched, watch};
use crate::config::unix_seconds;
use crate::health::{Gate, Readiness};
use crate::rollover::Wake;
use crate::zones::{Held, changes};

/// The readiness gate of the source (D222): open once a version built from the three lists serves.
const GATE: &str = "kubernetes";

/// Versions built, by result: `ok`, or `error` (the last version stays served).
const BUILDS: &str = "dedensd_kubernetes_builds_total";
/// How long the last build took, in seconds.
const BUILD_SECONDS: &str = "dedensd_kubernetes_build_seconds";
/// The objects the mirror holds, by `resource`.
const OBJECTS: &str = "dedensd_kubernetes_objects";
/// From the first change a version holds received to the version served, in seconds, of the last version served.
const LAG_SECONDS: &str = "dedensd_kubernetes_lag_seconds";
/// The Unix time of the last whole list of a resource (start, a 410, a relist asked), by `resource`: absent until
/// the first. It does not move when kube-rs resumes a watch, so it stays old in a healthy quiet cluster too: a
/// lost watch shows in the rate of D226's failure counter, not here.
const LAST_LIST_TIMESTAMP_SECONDS: &str = "dedensd_kubernetes_last_list_timestamp_seconds";
/// The endpoints and ports of the slices held that `dedens-kubernetes` dropped (D223), by `reason`.
const DROPPED: &str = "dedensd_kubernetes_dropped";
/// Objects the mirror's bounds left out (D225), by `resource`.
const BOUND_HITS: &str = "dedensd_kubernetes_bound_hits_total";
/// What the last version's bounds left out (D225), by `what`: `services`, `oversized`, `endpoints`, `names` and
/// `pointers`.
const LEFT_OUT: &str = "dedensd_kubernetes_left_out";

/// Describes the metrics of the source.
pub(crate) fn describe() {
    metrics::describe_counter!(
        BUILDS,
        "Kubernetes zone versions built, by result: spliced from the last, full, or error (the last stays served) (D227, D231)"
    );
    metrics::describe_gauge!(
        BUILD_SECONDS,
        "How long the last Kubernetes zone build took, in seconds (D227)"
    );
    metrics::describe_gauge!(OBJECTS, "Kubernetes objects mirrored, by resource (D227)");
    metrics::describe_gauge!(
        LAG_SECONDS,
        "From a Kubernetes change received to the version holding it served, in seconds, of the last version (D227)"
    );
    metrics::describe_gauge!(
        LAST_LIST_TIMESTAMP_SECONDS,
        "Unix time of the last whole list of a Kubernetes resource (start, 410, relist asked), by resource; it does not move when a watch resumes (D227)"
    );
    metrics::describe_gauge!(
        DROPPED,
        "Endpoints and ports of the EndpointSlices mirrored that were dropped, by reason (D223)"
    );
    metrics::describe_counter!(
        BOUND_HITS,
        "Kubernetes objects the mirror's bounds left out, by resource (D225)"
    );
    metrics::describe_gauge!(
        LEFT_OUT,
        "What the bounds of the last Kubernetes zone version left out, by what (D225)"
    );
}

/// How long the first build waits after the start of a process, which kept no version: a restart within the second
/// of its last build, or after the clock stepped back, would else reuse a serial a secondary has (D225).
const FIRST_WAIT: Duration = Duration::from_secs(1);

/// The longest the source waits without looking whether it is still wanted, and whether a relist is due.
const CHECK: Duration = Duration::from_secs(1);

/// The shortest time between two lists of a resource the source asks (D225): a relist is a LIST of up to
/// [`Bounds::SERVICES`](dedens_kubernetes::Bounds::SERVICES) objects. Each relist asked while the bound keeps
/// freeing room doubles it, up to [`RELIST_MAX`].
const RELIST_MIN: Duration = Duration::from_secs(60);

/// The longest time between two lists the source asks: kube-rs's watcher backoff tops at 30 s for an error, which a
/// bound is not; under churn at a full bound, a relist each quarter of an hour.
const RELIST_MAX: Duration = Duration::from_mins(15);

/// A cluster domain, as configured: what [`Kubernetes`] starts a source of, and starts again when its settings
/// change; the rest applies to the source running.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ClusterDomain {
    /// The mirror's settings: the cluster domain, its reverse zones, filters and bounds.
    pub(crate) settings: Settings,
    /// Whether its pod names answer (D224): applied by the reading of the configuration, to the version served.
    pub(crate) pods: Pods,
    /// How long the first version waits for the three lists; `None` waits for them.
    pub(crate) startup_timeout: Option<Duration>,
    /// The zones whose changes are kept for IXFR (D214): those with a `transfer` list.
    pub(crate) history: BTreeSet<Name<'static>>,
}

impl ClusterDomain {
    /// What applies to the source running.
    fn tuning(&self) -> Tuning {
        Tuning {
            startup_timeout: self.startup_timeout,
            history: self.history.clone(),
        }
    }
}

/// What a reload changes of the source running without starting it again, which would list the API anew.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Tuning {
    /// See [`ClusterDomain::startup_timeout`].
    startup_timeout: Option<Duration>,
    /// See [`ClusterDomain::history`].
    history: BTreeSet<Name<'static>>,
}

/// A version of the cluster domain, handed to the reload thread.
#[derive(Debug)]
pub(crate) struct Built {
    /// The cluster domain's zone, then the reverse zones, each with the changes that led to it.
    pub(crate) zones: Vec<(Arc<Zone>, History)>,
    /// The Namespaces held: what the cluster domain's names the zone does not hold answer (D224), with the `pods` of
    /// the configuration serving it.
    pub(crate) namespaces: BTreeSet<Label>,
    /// Whether it was built from the three lists.
    pub(crate) synced: bool,
    /// When the first change it holds was received: the lag, once it serves.
    pub(crate) since: Instant,
}

/// Where a source leaves its newest version for the reload thread: one at most, a version not taken replaced by the
/// next. A source of another [`Kubernetes::configure`] has a slot of its own, so that it cannot replace a version
/// of this one's.
#[derive(Debug)]
pub(crate) struct Slot {
    version: Mutex<Option<Built>>,
    wakes: mpsc::Sender<Wake>,
}

impl Slot {
    pub(crate) fn new(wakes: mpsc::Sender<Wake>) -> Self {
        Self {
            version: Mutex::new(None),
            wakes,
        }
    }

    /// Leaves `built`, replacing the version not taken; wakes the reload thread unless a wake is already on its way,
    /// so the wakes queued are one at most. `false` when the reload thread is gone.
    pub(crate) fn leave(&self, built: Built) -> bool {
        let before = (self.version.lock())
            .unwrap_or_else(PoisonError::into_inner)
            .replace(built);
        before.is_some() || self.wakes.send(Wake::Cluster).is_ok()
    }

    /// Takes the version left, if any.
    pub(crate) fn take(&self) -> Option<Built> {
        (self.version.lock())
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }
}

/// The relists of a resource the source asks (D225): one at least [`RELIST_MIN`] after the last list, the wait
/// doubling while the mirror wants one at each, back to [`RELIST_MIN`] once it wants none.
#[derive(Debug, Clone, Copy)]
struct Relisting {
    /// When the last list of the resource came; `None` before the first.
    listed: Option<Instant>,
    /// Whether a relist was asked since.
    asked: bool,
    /// The wait after a list before the next is asked.
    wait: Duration,
}

impl Default for Relisting {
    fn default() -> Self {
        Self {
            listed: None,
            asked: false,
            wait: RELIST_MIN,
        }
    }
}

impl Relisting {
    /// A list of the resource came at `now`.
    const fn listed(&mut self, now: Instant) {
        self.listed = Some(now);
        self.asked = false;
    }

    /// Whether to ask a relist at `now`, the mirror wanting one or not.
    fn ask(&mut self, wanted: bool, now: Instant) -> bool {
        let Some(due) = (self.listed)
            .filter(|_| !self.asked)
            .map(|listed| listed + self.wait)
        else {
            return false;
        };
        if now < due {
            return false;
        }
        if !wanted {
            self.wait = RELIST_MIN;
            return false;
        }
        self.asked = true;
        self.wait = (self.wait * 2).min(RELIST_MAX);
        true
    }
}

/// What the thread `dedensd-kubernetes` keeps, sans IO: the mirror, when the next version is due, and the last.
#[derive(Debug)]
struct Builder {
    mirror: Mirror,
    /// What the reload thread last set ([`Builder::tune`]).
    tuning: Tuning,
    /// When the source started.
    started: Instant,
    /// The first and the last change received that no version holds.
    pending: Option<(Instant, Instant)>,
    /// When the last build ended and how long it took; `None` before the first.
    last: Option<(Instant, Duration)>,
    /// The zones of the last version, this source's or the one before's, with their changes: none in a process that
    /// built none.
    zones: Vec<(Arc<Zone>, History)>,
    /// Whether the last version was built from the three lists.
    synced: bool,
    /// Whether the last version warned that the `ns_service` has no clusterIP.
    ns_unaddressed: bool,
    relisting: [(Resource, Relisting); 3],
    /// The bounds hit so far, exported.
    hits: Hits,
    /// What the last version's bounds left out.
    left_out: LeftOut,
}

impl Builder {
    fn new(domain: ClusterDomain, zones: Vec<(Arc<Zone>, History)>, started: Instant) -> Self {
        Self {
            tuning: domain.tuning(),
            mirror: Mirror::new(domain.settings),
            started,
            pending: None,
            last: None,
            zones,
            synced: false,
            ns_unaddressed: false,
            relisting: [
                Resource::Services,
                Resource::EndpointSlices,
                Resource::Namespaces,
            ]
            .map(|resource| (resource, Relisting::default())),
            hits: Hits::default(),
            left_out: LeftOut::default(),
        }
    }

    /// Takes what the reload thread last set in `shared`.
    fn tune(&mut self, shared: &Mutex<Tuning>) {
        let shared = shared.lock().unwrap_or_else(PoisonError::into_inner);
        if *shared != self.tuning {
            self.tuning.clone_from(&shared);
        }
    }

    /// Applies `watched`, received at `now`, `unix` seconds after the epoch.
    fn received(&mut self, watched: Watched, now: Instant, unix: u64) {
        let changed = match watched {
            Watched::List(list) => {
                let resource = match &list {
                    List::Services(_) => Resource::Services,
                    List::Slices(_) => Resource::EndpointSlices,
                    List::Namespaces(_) => Resource::Namespaces,
                };
                for (of, relisting) in &mut self.relisting {
                    if *of == resource {
                        relisting.listed(now);
                    }
                }
                #[expect(
                    clippy::cast_precision_loss,
                    reason = "a gauge is a float; the seconds number far below 2⁵²"
                )]
                metrics::gauge!(LAST_LIST_TIMESTAMP_SECONDS, "resource" => resource.as_str())
                    .set(unix as f64);
                self.mirror.replace(list)
            }
            Watched::Event(event) => self.mirror.apply(event),
        };
        // A version served before the sync is built again once it came, whatever changed: the gate waits for it.
        let unsynced = self.last.is_some() && !self.synced && self.mirror.synced();
        if changed || unsynced {
            let first = self.pending.map_or(now, |(first, _)| first);
            self.pending = Some((first, now));
        }
    }

    /// The resources whose relist to ask at `now`.
    fn relists(&mut self, now: Instant) -> Vec<Resource> {
        let wanted = self.mirror.relists();
        let mut asked = Vec::new();
        for (resource, relisting) in &mut self.relisting {
            if relisting.ask(wants(wanted, *resource), now) {
                asked.push(*resource);
            }
        }
        asked
    }

    /// When the next version is due; `None` while none is.
    fn due(&self) -> Option<Instant> {
        let Some((ended, took)) = self.last else {
            // The first: at the sync, or at the startup timeout with the Services listed.
            let at = if self.mirror.synced() {
                self.started
            } else if self.mirror.listed().services {
                self.started + self.tuning.startup_timeout?
            } else {
                return None;
            };
            return Some(if self.zones.is_empty() {
                at.max(self.started + FIRST_WAIT)
            } else {
                at
            });
        };
        let (first, latest) = self.pending?;
        let debounce = self.mirror.settings().debounce;
        let quiet = (latest + debounce.quiet).min(first + debounce.max);
        Some(quiet.max(ended + debounce.pause(took)))
    }

    /// Builds the version of what the mirror holds, its serial from `unix`, the clock in seconds; `None`, logged,
    /// when it fails, the last version staying served.
    fn build(&mut self, now: Instant, unix: u64) -> Option<Built> {
        let last = (self.zones.first()).map(|(zone, _)| Serial::new(zone.soa().serial));
        let serial = next_serial(unix, last);
        let since = self.pending.take().map_or(now, |(first, _)| first);
        let start = Instant::now();
        let built = self.mirror.build_next(serial);
        let took = start.elapsed();
        let first = self.last.replace((Instant::now(), took)).is_none();
        metrics::gauge!(BUILD_SECONDS).set(took.as_secs_f64());
        self.report();
        let Next {
            version,
            changes: spliced,
        } = match built {
            Ok(next) => next,
            // `Settings::validate` refuses a cluster domain whose apex names do not fit, so these are a bug of the
            // zone's build: they would come again, the mirror unchanged, so `pending` is not restored (D227).
            Err(error @ (BuildError::TooLong(_) | BuildError::Zone { .. })) => {
                metrics::counter!(BUILDS, "result" => "error").increment(1);
                tracing::error!(%error, "Kubernetes zone not built, the last version stays served");
                return None;
            }
        };
        let result = if spliced.is_some() { "spliced" } else { "full" };
        metrics::counter!(BUILDS, "result" => result).increment(1);
        let synced = self.mirror.synced();
        if first && !synced {
            let listed = self.mirror.listed();
            let missing = [
                (listed.services, Resource::Services),
                (listed.slices, Resource::EndpointSlices),
                (listed.namespaces, Resource::Namespaces),
            ]
            .into_iter()
            .filter(|(listed, _)| !listed)
            .map(|(_, resource)| resource.as_str())
            .collect::<Vec<_>>()
            .join(", ");
            tracing::warn!(missing, "Kubernetes startup timeout: serving what listed");
        }
        self.synced = synced;
        self.left(version.left_out);
        let unaddressed = !version.ns_addressed && self.mirror.settings().ns_service.is_some();
        if unaddressed && !self.ns_unaddressed {
            tracing::warn!(
                "the `ns_service` has no clusterIP: ns.dns of the cluster domain has no address"
            );
        }
        self.ns_unaddressed = unaddressed;
        // A version spliced brings each zone's changes; one built in full is compared with the last (D231).
        let mut changesets = (spliced.into_iter())
            .flat_map(|changes| iter::once(changes.zone).chain(changes.reverse));
        let zones: Vec<(Arc<Zone>, History)> = (iter::once(version.zone).chain(version.reverse))
            .map(|zone| {
                let apex = zone.apex().clone();
                let changeset = changesets.next();
                let history = (self.zones.iter())
                    .find(|(old, _)| old.apex() == &apex)
                    .filter(|_| self.tuning.history.contains(&apex))
                    .map_or_else(History::default, |(old, history)| match changeset {
                        Some(changeset) => (history.clone()).with(changeset, zone.record_count()),
                        None => changes(&apex, old, &zone, history.clone()),
                    });
                (zone, history)
            })
            .collect();
        self.zones.clone_from(&zones);
        tracing::info!(serial = serial.get(), synced, "Kubernetes zone built");
        Some(Built {
            zones,
            namespaces: version.namespaces,
            synced,
            since,
        })
    }

    /// Exports what the mirror holds and what its bounds left out, warning when a bound is first hit.
    fn report(&mut self) {
        let counts = self.mirror.counts();
        for (resource, count) in [
            (Resource::Services, counts.services),
            (Resource::EndpointSlices, counts.slices),
            (Resource::Namespaces, counts.namespaces),
        ] {
            #[expect(
                clippy::cast_precision_loss,
                reason = "a gauge is a float; the objects number far below 2⁵²"
            )]
            metrics::gauge!(OBJECTS, "resource" => resource.as_str()).set(count as f64);
        }
        for (invalid, count) in self.mirror.dropped() {
            #[expect(
                clippy::cast_precision_loss,
                reason = "a gauge is a float; the endpoints number far below 2⁵²"
            )]
            metrics::gauge!(DROPPED, "reason" => invalid.as_str()).set(count as f64);
        }
        let hits = self.mirror.hits();
        for (resource, now, before) in [
            (Resource::Services, hits.services, self.hits.services),
            (Resource::EndpointSlices, hits.slices, self.hits.slices),
            (Resource::Namespaces, hits.namespaces, self.hits.namespaces),
        ] {
            if before == 0 && now > 0 {
                tracing::warn!(
                    resource = resource.as_str(),
                    "the Kubernetes mirror's bound is hit: objects left out"
                );
            }
            metrics::counter!(BOUND_HITS, "resource" => resource.as_str())
                .increment(now.saturating_sub(before));
        }
        self.hits = hits;
    }

    /// Exports `left_out`, the last version's, warning when it first leaves out anything.
    fn left(&mut self, left_out: LeftOut) {
        if self.left_out == LeftOut::default() && left_out != LeftOut::default() {
            tracing::warn!(?left_out, "the Kubernetes zone's bounds left records out");
        }
        self.left_out = left_out;
        let LeftOut {
            services,
            oversized,
            endpoints,
            names,
            pointers,
        } = left_out;
        for (what, count) in [
            ("services", services),
            ("oversized", oversized),
            ("endpoints", endpoints),
            ("names", names),
            ("pointers", pointers),
        ] {
            #[expect(
                clippy::cast_precision_loss,
                reason = "a gauge is a float; what is left out numbers far below 2⁵²"
            )]
            metrics::gauge!(LEFT_OUT, "what" => what).set(count as f64);
        }
    }
}

/// Whether `resources` sets `resource`'s flag.
const fn wants(resources: Resources, resource: Resource) -> bool {
    match resource {
        Resource::Services => resources.services,
        Resource::EndpointSlices => resources.slices,
        Resource::Namespaces => resources.namespaces,
    }
}

/// The thread `dedensd-kubernetes`: what `events` hands over applied, each list drained before a build, each
/// version left in `slot`, and the `tuning` of the reload thread taken, until `alive` is dropped or the reload thread
/// is gone.
fn run(
    mut builder: Builder,
    alive: &Weak<()>,
    events: &Receiver<Watched>,
    relists: &Relists,
    (slot, tuning): (&Slot, &Mutex<Tuning>),
) {
    while alive.strong_count() > 0 {
        builder.tune(tuning);
        let wait = (builder.due()).map_or(CHECK, |due| {
            due.saturating_duration_since(Instant::now()).min(CHECK)
        });
        match events.recv_timeout(wait) {
            Ok(watched) => {
                builder.received(watched, Instant::now(), unix_seconds());
                for watched in events.try_iter().take(CHANNEL) {
                    builder.received(watched, Instant::now(), unix_seconds());
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => {
                tracing::error!("the Kubernetes watches ended: the last version stays served");
                return;
            }
        }
        let now = Instant::now();
        for resource in builder.relists(now) {
            relists.ask(resource);
        }
        if builder.due().is_some_and(|due| due <= now)
            && let Some(built) = builder.build(now, unix_seconds())
            && !slot.leave(built)
        {
            return;
        }
    }
}

/// The source of `domain` started: the watches over `connection`, and the thread `dedensd-kubernetes` leaving its
/// versions in `slot` while `alive` is held, going on from `zones`, the last version's, and taking `tuning`'s.
fn start(
    (domain, connection): (ClusterDomain, Source),
    zones: Vec<(Arc<Zone>, History)>,
    alive: Weak<()>,
    (slot, tuning): (Arc<Slot>, Arc<Mutex<Tuning>>),
) -> io::Result<()> {
    let (sender, events) = flume::bounded(CHANNEL);
    let relists = Arc::new(Relists::default());
    let labels = domain.settings.labels.clone();
    let namespace_labels = match &domain.settings.namespaces {
        Namespaces::Labelled(selector) => selector.clone(),
        Namespaces::All | Namespaces::Listed(_) => Selector::default(),
    };
    let builder = Builder::new(domain, zones, Instant::now());
    let asked = Arc::clone(&relists);
    thread::Builder::new()
        .name("dedensd-kubernetes".to_owned())
        .spawn(move || run(builder, &alive, &events, &asked, (&slot, &tuning)))?;
    watch(
        async move || connection.resolve().await,
        labels,
        namespace_labels,
        relists,
        sender,
    )?;
    Ok(())
}

/// The source configured, kept by the reload thread.
#[derive(Debug)]
pub(crate) struct Kubernetes {
    /// `kubernetes:` of the configuration, fixed at start; `None` without it.
    connection: Option<Source>,
    wakes: mpsc::Sender<Wake>,
    readiness: Readiness,
    running: Option<Running>,
}

/// A source configured.
#[derive(Debug)]
struct Running {
    domain: ClusterDomain,
    /// What the thread takes of `domain` that applies in place.
    tuning: Arc<Mutex<Tuning>>,
    /// Held while it runs, `None` when it did not start: its thread ends within [`CHECK`] once dropped, and the
    /// watches within a second after.
    _alive: Option<Arc<()>>,
    /// Closed while it did not start.
    gate: Gate,
}

impl Kubernetes {
    /// No source yet: [`configure`](Self::configure) starts one over `connection`, which hands its versions to
    /// `wakes`, its gate taken from `readiness`.
    pub(crate) const fn new(
        connection: Option<Source>,
        wakes: mpsc::Sender<Wake>,
        readiness: Readiness,
    ) -> Self {
        Self {
            connection,
            wakes,
            readiness,
            running: None,
        }
    }

    /// Runs the source of `domain`, the cluster domain of the configuration built, `None` for none. Its `pods`, its
    /// `startup_timeout` and its `history` apply in place; started again, with a mirror listed anew, when its
    /// settings changed, the versions of before served until the new source's first, its serials ahead of theirs;
    /// those of `zones` the last source built.
    pub(crate) fn configure(&mut self, domain: Option<ClusterDomain>, zones: &mut Held) {
        let domain = match (self.running.as_mut(), domain) {
            (None, None) => return,
            (Some(running), Some(domain)) if running.domain.settings == domain.settings => {
                *running
                    .tuning
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = domain.tuning();
                running.domain = domain;
                return;
            }
            (_, domain) => domain,
        };
        // Taken before the gate of before goes: open, it stays so.
        let gate = domain.as_ref().map(|_| self.readiness.gate(GATE));
        let slot = domain
            .as_ref()
            .map(|_| Arc::new(Slot::new(self.wakes.clone())));
        zones.generating(slot.clone());
        self.running = None;
        let (Some(domain), Some(gate), Some(slot)) = (domain, gate, slot) else {
            return;
        };
        let tuning = Arc::new(Mutex::new(domain.tuning()));
        let alive = if let Some(connection) = self.connection.clone() {
            let alive = Arc::new(());
            let started = start(
                (domain.clone(), connection),
                zones.last_generated(),
                Arc::downgrade(&alive),
                (slot, Arc::clone(&tuning)),
            );
            started
                .inspect_err(|error| tracing::error!(%error, "the Kubernetes source did not start"))
                .ok()
                .map(|()| alive)
        } else {
            tracing::error!(
                "a `kubernetes` zone needs the `kubernetes` connection, read at the start only: it takes a restart"
            );
            None
        };
        self.running = Some(Running {
            domain,
            tuning,
            _alive: alive,
            gate,
        });
    }

    /// A reload served the zones of `zones`: the lag of a version new to it exported, and the gate opened once it
    /// was built from the three lists.
    pub(crate) fn served(&self, zones: &mut Held) {
        let Some(running) = &self.running else {
            return;
        };
        if let Some((synced, since)) = zones.swapped() {
            metrics::gauge!(LAG_SECONDS).set(since.elapsed().as_secs_f64());
            if synced {
                running.gate.open();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECOND: Duration = Duration::from_secs(1);

    fn domain(startup_timeout: Option<Duration>) -> ClusterDomain {
        ClusterDomain {
            settings: Settings::new("cluster.local".parse().unwrap()),
            pods: Pods::Insecure,
            startup_timeout,
            history: BTreeSet::new(),
        }
    }

    /// D225: a relist at most each [`RELIST_MIN`] after the last list, the wait doubling while one is wanted at
    /// each, up to [`RELIST_MAX`], back to [`RELIST_MIN`] once none is.
    #[test]
    fn relists_are_rate_limited_with_backoff() {
        let start = Instant::now();
        let mut relisting = Relisting::default();
        assert!(
            !relisting.ask(true, start + RELIST_MAX),
            "never before a list"
        );
        relisting.listed(start);
        assert!(!relisting.ask(true, start + RELIST_MIN.saturating_sub(SECOND)));
        assert!(relisting.ask(true, start + RELIST_MIN));
        assert!(
            !relisting.ask(true, start + RELIST_MAX),
            "asked, not listed yet"
        );
        let mut listed = start + RELIST_MIN;
        let mut waits = Vec::new();
        for _ in 0..6 {
            relisting.listed(listed);
            let wait = relisting.wait;
            assert!(!relisting.ask(true, listed + wait.saturating_sub(SECOND)));
            assert!(relisting.ask(true, listed + wait));
            waits.push(wait.as_secs());
            listed += wait;
        }
        assert_eq!(waits, [120, 240, 480, 900, 900, 900]);
        relisting.listed(listed);
        assert!(!relisting.ask(false, listed + RELIST_MAX));
        assert!(
            relisting.ask(true, listed + RELIST_MAX),
            "back to the shortest wait"
        );
        assert_eq!(relisting.wait, RELIST_MIN * 2);
    }

    /// D227, D225: the first version waits for the three lists and a second after the start, or the startup
    /// timeout with the Services listed; the next, after the start of a source following another's, its serial
    /// ahead of that version's, the clock behind.
    #[test]
    fn the_first_version_waits_for_the_lists() {
        let start = Instant::now();
        let mut builder = Builder::new(domain(Some(5 * SECOND)), Vec::new(), start);
        assert_eq!(builder.due(), None);
        builder.received(Watched::List(List::Slices(Vec::new())), start, 1000);
        builder.received(Watched::List(List::Namespaces(Vec::new())), start, 1000);
        assert_eq!(
            builder.due(),
            None,
            "the Services unlisted, past the timeout"
        );
        builder.received(Watched::List(List::Services(Vec::new())), start, 1000);
        assert_eq!(builder.due(), Some(start + FIRST_WAIT));
        let built = builder.build(start, 1000).unwrap();
        assert!(built.synced);
        let apexes: Vec<_> = (built.zones.iter())
            .map(|(zone, _)| (zone.apex().to_string(), zone.soa().serial))
            .collect();
        assert_eq!(apexes, [("cluster.local.".to_owned(), 1000)]);
        assert_eq!(builder.due(), None, "nothing changed");
        builder.received(Watched::List(List::Services(Vec::new())), start, 1000);
        assert_eq!(builder.due(), None, "a list changing nothing");

        let mut next = Builder::new(domain(None), built.zones, start);
        next.received(Watched::List(List::Services(Vec::new())), start, 1000);
        assert_eq!(next.due(), None, "no startup timeout");
        next.received(Watched::List(List::Slices(Vec::new())), start, 1000);
        next.received(Watched::List(List::Namespaces(Vec::new())), start, 1000);
        assert_eq!(next.due(), Some(start), "a version kept: no first wait");
        let built = next.build(start, 900).unwrap();
        assert_eq!(built.zones[0].0.soa().serial, 1001);
    }

    /// D227: at the startup timeout, the Services listed, what listed serves, not synced; the lists that come after
    /// build it again, debounced.
    #[test]
    fn the_startup_timeout_serves_what_listed() {
        let start = Instant::now();
        let mut builder = Builder::new(domain(Some(5 * SECOND)), Vec::new(), start);
        builder.received(Watched::List(List::Services(Vec::new())), start, 1000);
        assert_eq!(builder.due(), Some(start + 5 * SECOND));
        let built = builder.build(start + 5 * SECOND, 1000).unwrap();
        assert!(!built.synced);
        assert_eq!(builder.due(), None);
        let listed = start + 6 * SECOND;
        builder.received(Watched::List(List::Slices(Vec::new())), listed, 1000);
        builder.received(Watched::List(List::Namespaces(Vec::new())), listed, 1000);
        let debounce = builder.mirror.settings().debounce;
        let due = builder.due().unwrap();
        assert!(due >= listed + debounce.quiet, "{due:?}");
        let built = builder.build(due, 1002).unwrap();
        assert!(built.synced);
        assert_eq!(built.since, listed);
    }

    /// D225: a list restarts the relist wait of its resource alone.
    #[test]
    fn a_list_restarts_its_resource_wait_alone() {
        let start = Instant::now();
        let mut builder = Builder::new(domain(None), Vec::new(), start);
        builder.received(Watched::List(List::Slices(Vec::new())), start, 1000);
        let listed: Vec<_> = (builder.relisting.iter())
            .map(|(resource, relisting)| (*resource, relisting.listed))
            .collect();
        assert_eq!(
            listed,
            [
                (Resource::Services, None),
                (Resource::EndpointSlices, Some(start)),
                (Resource::Namespaces, None),
            ]
        );
    }

    /// D225: a Namespace held going, where the bound left Namespaces out, asks their relist once the wait is over,
    /// and only theirs.
    #[test]
    fn a_key_gone_past_a_bound_asks_its_relist() {
        let namespaces = namespaces();
        assert!(namespaces.len() > 1, "{namespaces:?}");
        let mut domain = domain(None);
        domain.settings.bounds.namespaces = 1;
        let start = Instant::now();
        let mut builder = Builder::new(domain, Vec::new(), start);
        for list in [
            List::Services(Vec::new()),
            List::Slices(Vec::new()),
            List::Namespaces(namespaces.clone()),
        ] {
            builder.received(Watched::List(list), start, 1000);
        }
        for namespace in namespaces {
            let gone = dedens_kubernetes::Change::Deleted(namespace);
            builder.received(
                Watched::Event(dedens_kubernetes::Event::Namespace(gone)),
                start,
                1000,
            );
        }
        assert_eq!(
            builder.relists(start + RELIST_MIN.saturating_sub(SECOND)),
            []
        );
        assert_eq!(builder.relists(start + RELIST_MIN), [Resource::Namespaces]);
        assert_eq!(
            builder.relists(start + RELIST_MAX),
            [],
            "asked, not listed yet"
        );
    }

    /// A version of no zone, built `after` the start.
    fn built(after: Duration) -> Built {
        Built {
            zones: Vec::new(),
            namespaces: BTreeSet::new(),
            synced: true,
            since: Instant::now() + after,
        }
    }

    /// D227: the thread runs while its source is held, the watches still sending, and ends within [`CHECK`] once it
    /// is dropped: a reload does not keep it.
    #[test]
    fn the_thread_ends_with_its_source() {
        let builder = Builder::new(domain(None), Vec::new(), Instant::now());
        let source = Arc::new(());
        let alive = Arc::downgrade(&source);
        let (sender, events) = flume::bounded(1);
        let (wakes, _woken) = mpsc::channel();
        let slot = Slot::new(wakes);
        let tuning = Mutex::new(domain(None).tuning());
        let (ended, done) = mpsc::channel();
        thread::spawn(move || {
            run(
                builder,
                &alive,
                &events,
                &Relists::default(),
                (&slot, &tuning),
            );
            ended.send(()).unwrap();
        });
        // A cycle of its wait passes, the source held.
        assert_eq!(
            done.recv_timeout(CHECK + CHECK / 2),
            Err(mpsc::RecvTimeoutError::Timeout),
            "still running"
        );
        drop(source);
        assert_eq!(done.recv_timeout(CHECK + CHECK / 2), Ok(()), "ended");
        drop(sender);
    }

    /// D227: the thread leaves the first version in its slot once due, not before: the lists listed at once, a while
    /// after the start.
    #[test]
    fn the_thread_hands_the_first_version_once_due() {
        let builder = Builder::new(domain(None), Vec::new(), Instant::now());
        let source = Arc::new(());
        let alive = Arc::downgrade(&source);
        let (sender, events) = flume::bounded(CHANNEL);
        let (wakes, woken) = mpsc::channel();
        let slot = Arc::new(Slot::new(wakes));
        let tuning = Mutex::new(domain(None).tuning());
        let left = Arc::clone(&slot);
        thread::spawn(move || {
            run(
                builder,
                &alive,
                &events,
                &Relists::default(),
                (&left, &tuning),
            );
        });
        for list in [
            List::Services(Vec::new()),
            List::Slices(Vec::new()),
            List::Namespaces(Vec::new()),
        ] {
            sender.send(Watched::List(list)).unwrap();
        }
        assert!(woken.recv_timeout(FIRST_WAIT / 2).is_err(), "not due");
        assert!(matches!(
            woken.recv_timeout(Duration::from_secs(5)),
            Ok(Wake::Cluster)
        ));
        assert!(slot.take().is_some(), "due");
        drop(source);
    }

    /// D227: a slot holds one version, the newest, and wakes once for the versions left before it is taken: the
    /// memory is the version served and one waiting, whatever the reload thread is busy with; once it is taken,
    /// the next wakes again, and a reload thread gone is told.
    #[test]
    fn a_slot_holds_the_newest_version_and_wakes_once() {
        let (wakes, woken) = mpsc::channel();
        let slot = Slot::new(wakes);
        assert!(slot.take().is_none());
        for second in 1..=3 {
            assert!(slot.leave(built(second * SECOND)));
        }
        assert_eq!(woken.try_iter().count(), 1, "one wake for three versions");
        let taken = slot.take().unwrap();
        assert!(taken.since > Instant::now() + 2 * SECOND, "the newest");
        assert!(slot.take().is_none(), "taken once");
        assert!(slot.leave(built(SECOND)));
        assert_eq!(woken.try_iter().count(), 1, "woken again once taken");
        drop(woken);
        assert!(
            slot.leave(built(SECOND)),
            "a version waiting: no wake to fail"
        );
        slot.take();
        assert!(!slot.leave(built(SECOND)), "the reload thread is gone");
    }

    /// D227: a settings change starts the source again, in its own slot; the `pods`, the `startup_timeout` and the
    /// `history` change in place, the lists kept; the source dropped ends its slot.
    #[test]
    fn only_a_settings_change_starts_the_source_again() {
        let (wakes, _woken) = mpsc::channel();
        let mut kubernetes = Kubernetes::new(None, wakes, Readiness::default());
        let mut zones = Held::default();
        kubernetes.configure(Some(domain(None)), &mut zones);
        let started = Arc::clone(&kubernetes.running.as_ref().unwrap().tuning);
        let slot = Arc::clone(zones.slot().unwrap());

        let mut tuned = domain(Some(SECOND));
        tuned.pods = Pods::Disabled;
        tuned.history = BTreeSet::from(["cluster.local.".parse().unwrap()]);
        kubernetes.configure(Some(tuned.clone()), &mut zones);
        let running = kubernetes.running.as_ref().unwrap();
        assert!(Arc::ptr_eq(&started, &running.tuning), "kept");
        assert!(Arc::ptr_eq(&slot, zones.slot().unwrap()), "kept");
        assert_eq!(*started.lock().unwrap(), tuned.tuning(), "tuned");
        assert_eq!(running.domain, tuned, "the pods are read from it");

        let mut changed = tuned;
        changed.settings.bounds.namespaces = 1;
        kubernetes.configure(Some(changed), &mut zones);
        let running = kubernetes.running.as_ref().unwrap();
        assert!(!Arc::ptr_eq(&started, &running.tuning), "started again");
        assert!(!Arc::ptr_eq(&slot, zones.slot().unwrap()), "own slot");

        kubernetes.configure(None, &mut zones);
        assert!(kubernetes.running.is_none());
        assert!(zones.slot().is_none());
    }

    /// D227: the thread takes the `startup_timeout` and the `history` the reload thread set, in place.
    #[test]
    fn the_builder_takes_what_the_reload_tunes() {
        let start = Instant::now();
        let mut builder = Builder::new(domain(None), Vec::new(), start);
        builder.received(Watched::List(List::Services(Vec::new())), start, 1000);
        assert_eq!(builder.due(), None, "no startup timeout");
        let tuned = Mutex::new(domain(Some(5 * SECOND)).tuning());
        builder.tune(&tuned);
        assert_eq!(builder.due(), Some(start + 5 * SECOND));

        // The history of the cluster zone: kept from the next build once on, dropped at the next once off.
        let first = builder.build(start + 5 * SECOND, 1000).unwrap();
        assert!(first.zones[0].1.is_empty(), "off");
        let mut on = domain(None);
        on.history = BTreeSet::from(["cluster.local.".parse().unwrap()]);
        builder.tune(&Mutex::new(on.tuning()));
        let after = start + 10 * SECOND;
        builder.received(Watched::List(List::Namespaces(namespaces())), after, 1001);
        let second = builder.build(after, 1001).unwrap();
        assert!(!second.zones[0].1.is_empty(), "on");
        builder.tune(&tuned);
        builder.received(Watched::List(List::Namespaces(Vec::new())), after, 1002);
        let third = builder.build(after, 1002).unwrap();
        assert!(third.zones[0].1.is_empty(), "off again");
    }

    /// D225: a version is built a pause after the last one ends, however soon a change comes.
    #[test]
    fn a_build_waits_the_pause_after_the_last() {
        let start = Instant::now();
        let mut builder = Builder::new(domain(None), Vec::new(), start);
        for list in [
            List::Services(Vec::new()),
            List::Slices(Vec::new()),
            List::Namespaces(Vec::new()),
        ] {
            builder.received(Watched::List(list), start, 1000);
        }
        builder.build(start, 1000).unwrap();
        let after = Instant::now();
        builder.received(Watched::List(List::Namespaces(namespaces())), after, 1000);
        let due = builder.due().unwrap();
        // The pause is a second at least; the quiet, 100 ms.
        assert!(
            due >= after + Duration::from_millis(500),
            "{:?}",
            due - after
        );
    }

    /// D227: the warning that the `ns_service` has no clusterIP comes once, as it starts, not at each version.
    #[test]
    fn the_ns_service_warns_on_the_transition_only() {
        #[derive(Clone, Default)]
        struct Log(Arc<Mutex<Vec<u8>>>);
        impl io::Write for Log {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.0.lock().unwrap().write(bytes)
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let log = Log::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer({
                let log = log.clone();
                move || log.clone()
            })
            .finish();
        let warnings = || {
            let log = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
            log.matches("has no clusterIP").count()
        };
        tracing::subscriber::with_default(subscriber, || {
            let mut domain = domain(None);
            domain.settings.ns_service = Some(dedens_kubernetes::ServiceKey {
                namespace: "kube-system".parse().unwrap(),
                name: "dns".parse().unwrap(),
            });
            let start = Instant::now();
            let mut builder = Builder::new(domain, Vec::new(), start);
            for list in [
                List::Services(Vec::new()),
                List::Slices(Vec::new()),
                List::Namespaces(Vec::new()),
            ] {
                builder.received(Watched::List(list), start, 1000);
            }
            builder.build(start, 1000).unwrap();
            assert_eq!(warnings(), 1, "on the transition");
            builder.build(start, 1001).unwrap();
            builder.build(start, 1002).unwrap();
            assert_eq!(warnings(), 1, "not again");
            builder.ns_unaddressed = false;
            builder.build(start, 1003).unwrap();
            assert_eq!(warnings(), 2, "again once it was addressed");
        });
    }

    /// The Namespaces of the captured list.
    fn namespaces() -> Vec<dedens_kubernetes::Namespace> {
        let body = dedens_testkit::kubernetes::Request::read(
            dedens_testkit::kubernetes::MINORS[0],
            "namespaces",
        )
        .body;
        let api: k8s_openapi::List<k8s_openapi::api::core::v1::Namespace> =
            serde_json::from_slice(&body).unwrap();
        (api.items.iter())
            .map(|namespace| namespace.try_into().unwrap())
            .collect()
    }

    /// D231: the first version and the one after a relist are built in full, a version after a watch's change is
    /// spliced from the last; the IXFR history holds each version's changes either way.
    #[test]
    fn a_relist_builds_in_full() {
        let recorder = metrics_util::debugging::DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        let start = Instant::now();
        let mut domain = domain(None);
        domain.history = [domain.settings.zone.clone()].into();
        let mut builder = Builder::new(domain, Vec::new(), start);
        let lists = || {
            [
                List::Services(Vec::new()),
                List::Slices(Vec::new()),
                List::Namespaces(namespaces()),
            ]
        };
        let mut tips = Vec::new();
        metrics::with_local_recorder(&recorder, || {
            for (n, relist) in [(1000, true), (1001, false), (1002, true)] {
                if relist {
                    for list in lists() {
                        builder.received(Watched::List(list), start, n);
                    }
                } else {
                    let gone = namespaces().pop().unwrap();
                    let gone = dedens_kubernetes::Event::Namespace(
                        dedens_kubernetes::Change::Deleted(gone),
                    );
                    builder.received(Watched::Event(gone), start, n);
                }
                let built = builder.build(start + FIRST_WAIT, n).unwrap();
                tips.push(built.zones[0].1.tip().map(Serial::get));
            }
        });
        let mut results: Vec<_> = (snapshotter.snapshot().into_vec().into_iter())
            .filter(|(key, ..)| key.key().name() == BUILDS)
            .flat_map(|(key, .., value)| {
                let labels: Vec<_> = key.key().labels().map(|l| l.value().to_owned()).collect();
                labels
                    .into_iter()
                    .map(move |label| (label, format!("{value:?}")))
            })
            .collect();
        results.sort();
        assert_eq!(
            results,
            [
                ("full".to_owned(), "Counter(2)".to_owned()),
                ("spliced".to_owned(), "Counter(1)".to_owned()),
            ]
        );
        assert_eq!(tips, [None, Some(1001), Some(1002)]);
    }

    /// D227: a build exports its metrics, each described: what the mirror holds, and what its bound left out.
    #[test]
    fn a_build_exports_described_metrics() {
        let namespaces = namespaces();
        let held = namespaces.len();
        let recorder = metrics_util::debugging::DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        metrics::with_local_recorder(&recorder, || {
            describe();
            let mut domain = domain(None);
            domain.settings.bounds.namespaces = 1;
            let start = Instant::now();
            let mut builder = Builder::new(domain, Vec::new(), start);
            for list in [
                List::Services(Vec::new()),
                List::Slices(Vec::new()),
                List::Namespaces(namespaces),
            ] {
                builder.received(Watched::List(list), start, 1000);
            }
            builder.build(start + FIRST_WAIT, 1000).unwrap();
            builder.build(start + FIRST_WAIT, 1001).unwrap();
        });
        let snapshot = snapshotter.snapshot().into_vec();
        let value = |name: &str, label: &str| {
            (snapshot.iter())
                .find(|(key, ..)| {
                    key.key().name() == name
                        && key.key().labels().any(|found| found.value() == label)
                })
                .map(|(.., value)| format!("{value:?}"))
        };
        assert_eq!(value(OBJECTS, "namespaces").as_deref(), Some("Gauge(1.0)"));
        assert_eq!(
            value(BOUND_HITS, "namespaces"),
            Some(format!("Counter({})", held - 1)),
            "counted once"
        );
        assert_eq!(value(LEFT_OUT, "services").as_deref(), Some("Gauge(0.0)"));
        assert_eq!(
            value(LAST_LIST_TIMESTAMP_SECONDS, "namespaces").as_deref(),
            Some("Gauge(1000.0)"),
            "the clock of the list"
        );
        let mut exported: Vec<_> = (snapshot.iter())
            .map(|(key, _, description, _)| (key.key().name().to_owned(), description.is_some()))
            .collect();
        exported.dedup();
        for name in [
            BUILDS,
            BUILD_SECONDS,
            OBJECTS,
            LAST_LIST_TIMESTAMP_SECONDS,
            BOUND_HITS,
            LEFT_OUT,
        ] {
            assert!(
                exported.contains(&(name.to_owned(), true)),
                "{name}: {exported:?}"
            );
        }
        assert!(
            exported.iter().all(|(_, described)| *described),
            "{exported:?}"
        );
    }
}
