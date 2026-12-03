//! A run's hosts: clients, one resolver and the upstream servers, on a simulated network that a seed shapes.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dedens_net::tls::{Presented, Trust};
use dedens_server::{Pipeline, Server, Via};
use dedens_testkit::recursion::Resolution;
use dedensd::SimulatedZone;
use metrics_util::debugging::{DebugValue, DebuggingRecorder};
use turmoil::Sim;

use crate::client::Client;
use crate::dot;
use crate::fault::Fault;
use crate::oracle::Expected;
use crate::resolver::{self, Build, Resolver};
use crate::seed::{Rng, Seed};
use crate::stub::Stub;
use crate::trace::{Event, Trace, What};
use crate::upstream::{self, Answers};

/// The port of the resolver and of the upstream servers.
const PORT: u16 = 53;

/// The longest a run lasts in simulated time, by default: more than the longest query (three tries of five
/// seconds, a try more for each fallback) and the resolver's own tries behind it.
const DURATION: Duration = Duration::from_secs(120);

/// The step of simulated time, by default: turmoil's.
const TICK: Duration = Duration::from_millis(1);

/// How long into a run the clients start: the hosts have bound their ports by then, as a server that has been up
/// before its clients. turmoil starts hosts in no fixed order, and a datagram or a connection to a port not bound yet
/// is lost or refused.
const START: Duration = Duration::from_millis(5);

/// The counters of the panics `dedensd`'s loop catches and of the restarts they cause (D121).
const CAUGHT: [&str; 2] = [
    "dedensd_task_panics_total",
    "dedensd_listener_restarts_total",
];

/// The start of a run by default, 2026-01-01T00:00:00Z: the same in every run, so that the clocks of the hosts
/// (`turmoil::since_epoch`) do not depend on when the test runs.
const EPOCH: Duration = Duration::from_hours(490_896);

/// What an upstream server speaks.
#[derive(Debug, Clone, Copy)]
enum Speaks {
    /// Plain DNS, on port 53.
    Dns,
    /// DNS over TLS, on [`dot::PORT`], with the certificate of [`dot::certificates`] for [`dot::NAME`].
    Tls,
}

/// What the resolver host runs.
#[derive(Debug, Clone, Copy)]
enum Software {
    /// [`Resolver::serve`], the driver mirroring `dedensd`'s glue (D133).
    Driver,
    /// [`Resolver::serve_dedensd`], `dedensd`'s own serving loop (D182).
    Dedensd,
}

/// An authoritative server that is `dedensd`.
enum Dedensd {
    /// Its serving loop, through the pipeline made at each start ([`Topology::dedensd_at`]).
    Serving(Build),
    /// Its secondary zones, kept in `state_dir` ([`Topology::secondary_at`]).
    Secondary {
        state_dir: PathBuf,
        zones: Vec<SimulatedZone>,
    },
}

/// Which hosts a run has; [`Topology::build`] makes them.
pub struct Topology {
    upstreams: Vec<(Answers, Speaks)>,
    /// The authoritative servers, by address: hosts named by it, in its order (D189).
    authorities: BTreeMap<IpAddr, Answers>,
    /// The authoritative servers that are `dedensd`, by address.
    zones: BTreeMap<IpAddr, Dedensd>,
    /// The answers of the resolutions loaded, [`Expected::resolved`].
    resolved: Vec<Expected>,
    epoch: SystemTime,
    duration: Duration,
    tick: Duration,
    /// The least and the most a message takes, if not turmoil's.
    latency: Option<(Duration, Duration)>,
    repair_rate: Option<f64>,
    /// The segments a TCP connection carries unread each way, if not turmoil's.
    tcp_capacity: Option<usize>,
    pipeline: Build,
    software: Software,
    #[cfg(feature = "dnscrypt")]
    dnscrypt: Option<(Arc<str>, [u8; 32])>,
}

impl fmt::Debug for Topology {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Topology")
            .field("upstreams", &self.upstreams)
            .field("authorities", &self.authorities)
            .field("zones", &self.zones.keys())
            .field("resolved", &self.resolved)
            .field("epoch", &self.epoch)
            .field("duration", &self.duration)
            .field("tick", &self.tick)
            .field("latency", &self.latency)
            .field("repair_rate", &self.repair_rate)
            .field("tcp_capacity", &self.tcp_capacity)
            .field("software", &self.software)
            .finish_non_exhaustive()
    }
}

impl Default for Topology {
    fn default() -> Self {
        Self {
            upstreams: Vec::new(),
            authorities: BTreeMap::new(),
            zones: BTreeMap::new(),
            resolved: Vec::new(),
            epoch: UNIX_EPOCH + EPOCH,
            duration: DURATION,
            tick: TICK,
            latency: None,
            repair_rate: None,
            tcp_capacity: None,
            pipeline: Rc::new(resolver::pipeline),
            software: Software::Driver,
            #[cfg(feature = "dnscrypt")]
            dnscrypt: None,
        }
    }
}

impl Topology {
    /// A topology with no upstream server yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds an upstream server answering from `answers`; the resolver asks them in the order added.
    #[must_use]
    pub fn upstream(mut self, answers: Answers) -> Self {
        self.upstreams.push((answers, Speaks::Dns));
        self
    }

    /// Adds an upstream server answering from `answers` over DNS over TLS only (RFC 7858), as [`World::dot_server`]
    /// does; the resolver forwards to it over TLS, trusting its certificate authority.
    #[must_use]
    pub fn dot_upstream(mut self, answers: Answers) -> Self {
        self.upstreams.push((answers, Speaks::Tls));
        self
    }

    /// Adds an authoritative server of the Internet at `addr`, an address of a captured resolution (D188), answering
    /// from `answers` ([`Answers::exchanges`]) over UDP and TCP, in place of the one there; [`Node::Host`] names it
    /// to a fault. No resolver forwards to it: a client asks it, or a pipeline that iterates (D189).
    ///
    /// [`Node::Host`]: crate::fault::Node::Host
    #[must_use]
    pub fn authoritative_at(mut self, addr: IpAddr, answers: Answers) -> Self {
        self.authorities.insert(addr, answers);
        self
    }

    /// Adds an authoritative server at `addr` that is `dedensd`, its serving loop of UDP and TCP
    /// ([`Resolver::serve_dedensd`]) answering through the pipeline `build` makes at each start: an authoritative
    /// stage serving zones (D208). `addr` is no other server's. What its zones answer is the scenario's to expect:
    /// [`Topology::expecting`].
    #[must_use]
    pub fn dedensd_at(mut self, addr: IpAddr, build: impl Fn() -> Pipeline + 'static) -> Self {
        let build: Build = Rc::new(move |_: &[Server]| build());
        self.zones.insert(addr, Dedensd::Serving(build));
        self
    }

    /// Adds an authoritative server at `addr` that is `dedensd` serving the secondary `zones` alone, with its
    /// secondaries' task: each transferred from its primaries, refreshed, expired and kept in `state_dir`, which a
    /// restart reads again (D215, D219). `addr` is no other server's; a scenario gives each seed a `state_dir` of its
    /// own. What its zones answer is the scenario's to expect: [`Topology::expecting`].
    #[must_use]
    pub fn secondary_at(
        mut self,
        addr: IpAddr,
        state_dir: &Path,
        zones: Vec<SimulatedZone>,
    ) -> Self {
        let state_dir = state_dir.to_path_buf();
        (self.zones).insert(addr, Dedensd::Secondary { state_dir, zones });
        self
    }

    /// Expects `expected` for its question, an answer of servers whose data the topology does not hold: those of
    /// [`Topology::dedensd_at`].
    #[must_use]
    pub fn expecting(mut self, expected: Expected) -> Self {
        self.resolved.push(expected);
        self
    }

    /// Adds the authoritative servers of `resolution`, each at its address answering the exchanges captured from it
    /// (after those of the resolutions loaded before), expects [`Expected::resolved`] for its question, and starts
    /// the simulation at its capture's time, when its signatures are valid (D189).
    #[must_use]
    pub fn resolution(mut self, resolution: &Resolution) -> Self {
        let servers: BTreeSet<IpAddr> = resolution.exchanges.iter().map(|e| e.server).collect();
        for addr in servers {
            let held = self.authorities.remove(&addr).unwrap_or_default();
            let answers = held.exchanges(resolution.exchanges.iter().filter(|e| e.server == addr));
            self.authorities.insert(addr, answers);
        }
        self.resolved.extend(Expected::resolved(resolution));
        self.epoch = UNIX_EPOCH + Duration::from_secs(resolution.captured_at);
        self
    }

    /// Starts the simulation at `epoch` by the clocks of its hosts (`turmoil::since_epoch`), as signatures in
    /// captured zones are valid for some date only; by default, 2026-01-01.
    #[must_use]
    pub const fn epoch(mut self, epoch: SystemTime) -> Self {
        self.epoch = epoch;
        self
    }

    /// Ends the run, with an error, after `duration` of simulated time; by default, two minutes.
    #[must_use]
    pub const fn duration(mut self, duration: Duration) -> Self {
        self.duration = duration;
        self
    }

    /// Steps the simulation by `tick` of simulated time; by default 1 ms, turmoil's. A run of minutes, as the retries
    /// of a failure are, takes seconds of real time at 1 ms: a coarser step keeps it within D133's budget, where no
    /// latency or order under it matters.
    #[must_use]
    pub const fn tick(mut self, tick: Duration) -> Self {
        self.tick = tick;
        self
    }

    /// Has each message take between `min` and `max`, most near `min` (turmoil's exponential curve), in place of
    /// turmoil's 0 to 100 ms: a round trip's spread then within what a timer near the round trip waits (D196).
    #[must_use]
    pub const fn latency(mut self, min: Duration, max: Duration) -> Self {
        self.latency = Some((min, max));
        self
    }

    /// The probability for a link that [`Fault::Loss`] broke to be repaired by each message sent on it; by
    /// default 1, turmoil's. turmoil has no setter for it during a run, so it holds from the start.
    #[must_use]
    pub const fn repair_rate(mut self, rate: f64) -> Self {
        self.repair_rate = Some(rate);
        self
    }

    /// The segments, a write each, that a TCP connection carries unread each way before a write waits; by default
    /// 64, turmoil's, which carry 4 MiB of a zone transfer's writes of up to 64 KiB: a reader that reads nothing
    /// holds back the writer of a smaller transfer only below them. It bounds the connections a listener has not
    /// accepted too: one more panics turmoil.
    #[must_use]
    pub const fn tcp_capacity(mut self, segments: usize) -> Self {
        self.tcp_capacity = Some(segments);
        self
    }

    /// Makes `build` the resolver's pipeline instead of [`resolver::pipeline`] (a cache and a forwarding stage):
    /// the stages, limits and access rules a scenario tests. It gets the upstream servers and runs each time the resolver starts, a bounce included, so a restart begins with an empty cache.
    ///
    /// The cache must keep `shards: 1` ([`resolver::pipeline_with`] forces it): its shards are picked by a hash that
    /// differs from one process to the next, which a trace that must replay cannot have.
    #[must_use]
    pub fn resolver(mut self, build: impl Fn(&[Server]) -> Pipeline + 'static) -> Self {
        self.pipeline = Rc::new(build);
        self
    }

    /// Runs `dedensd`'s serving loop of UDP and TCP on the resolver host ([`Resolver::serve_dedensd`]) in place of
    /// the driver ([`Resolver::serve`]), on the simulated network and clock (D182 lists what no scenario reaches).
    /// The trace then has none of the resolver's `Replied`, `Forwarded` and `Stored`.
    #[must_use]
    pub const fn dedensd(mut self) -> Self {
        self.software = Software::Dedensd;
        self
    }

    /// Has `dedensd`'s loop ([`Topology::dedensd`]) answer as the `DNSCrypt` provider `name` (D99), its signing key made
    /// from `seed`, over UDP and TCP on port 53, in place of plain DNS: a client asks the certificates in the clear
    /// and then seals its queries. The short-term keys are dated from the run's epoch, so that they rotate and expire
    /// on simulated time.
    #[cfg(feature = "dnscrypt")]
    #[must_use]
    pub fn dnscrypt(mut self, name: &str, seed: [u8; 32]) -> Self {
        self.software = Software::Dedensd;
        self.dnscrypt = Some((Arc::from(name), seed));
        self
    }

    /// Turmoil's settings of the run: `seed`'s order of hosts and latencies, and the topology's times.
    fn turmoil(&self, seed: Seed) -> turmoil::Builder {
        let mut builder = turmoil::Builder::new();
        builder
            .rng_seed(seed.0)
            .epoch(self.epoch)
            .simulation_duration(self.duration)
            .tick_duration(self.tick)
            .enable_random_order();
        if let Some(rate) = self.repair_rate {
            builder.repair_rate(rate);
        }
        if let Some(segments) = self.tcp_capacity {
            builder.tcp_capacity(segments);
        }
        if let Some((min, max)) = self.latency {
            builder.min_message_latency(min).max_message_latency(max);
        }
        builder
    }

    /// Makes the simulation: the resolver (`resolver`), the upstream servers (`upstream-<n>`) and the authoritative
    /// ones (named by their address), on a network whose latencies and order of hosts follow `seed`. Clients are added to the [`World`].
    #[must_use]
    pub fn build(self, seed: Seed) -> World {
        let mut sim = self.turmoil(seed).build();
        let trace = Trace::new();
        let expected: Rc<[Expected]> = self
            .upstreams
            .iter()
            .flat_map(|(answers, _)| answers.expected())
            .chain(self.resolved)
            .collect();
        // Made by the first server over TLS only: a run with none stays as it was before them.
        let mut certificates = None;
        let mut servers = Vec::new();
        for (n, (answers, speaks)) in self.upstreams.into_iter().enumerate() {
            let name = format!("upstream-{n}");
            let host = sim.lookup(name.as_str());
            let rng = Rc::new(RefCell::new(Rng::new(seed, upstream_stream(n))));
            let (answers, trace) = (Rc::new(answers), trace.clone());
            match speaks {
                Speaks::Dns => {
                    sim.host(name, move || {
                        upstream::serve(Rc::clone(&answers), host, Rc::clone(&rng), trace.clone())
                    });
                    servers.push(Server::from(SocketAddr::new(host, PORT)));
                }
                Speaks::Tls => {
                    let (_, presented) = certificates.get_or_insert_with(|| dot::certificates(0));
                    let presented = Arc::clone(presented);
                    sim.host(name, move || {
                        dot::serve(
                            Rc::clone(&answers),
                            host,
                            Arc::clone(&presented),
                            Rc::clone(&rng),
                            trace.clone(),
                        )
                    });
                    servers.push(Server {
                        addr: SocketAddr::new(host, dot::PORT),
                        via: Via::Tls(Some(dot::NAME.into())),
                    });
                }
            }
        }
        let start = START.max(2 * self.tick);
        host_authorities(
            &mut sim,
            (seed, &trace, start),
            self.authorities,
            self.zones,
        );
        let host = sim.lookup("resolver");
        let addrs = servers.iter().map(|server| server.addr).collect();
        let resolver = Resolver {
            upstreams: servers,
            trust: certificates.map(|(ca, _)| Trust::Roots(vec![ca])),
            rng: Rc::new(RefCell::new(Rng::new(seed, 0))),
            trace: trace.clone(),
            build: self.pipeline,
            #[cfg(feature = "dnscrypt")]
            dnscrypt: self.dnscrypt.map(|(name, seed)| resolver::Provider {
                name,
                seed,
                unix: self
                    .epoch
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |since| since.as_secs()),
            }),
        };
        let software = self.software;
        sim.host("resolver", move || {
            let resolver = resolver.clone();
            async move {
                match software {
                    Software::Driver => resolver.serve(host).await,
                    Software::Dedensd => resolver.serve_dedensd(host).await,
                }
            }
        });
        World {
            sim,
            seed,
            trace,
            expected,
            faults: Vec::new(),
            picks: Rng::new(seed, PICKS),
            resolver: SocketAddr::new(host, PORT),
            upstreams: addrs,
            named: 0,
            dots: 0,
            clients: 0,
            start,
        }
    }
}

/// A simulation: its hosts and the trace of what they do.
pub struct World {
    sim: Sim<'static>,
    seed: Seed,
    trace: Trace,
    expected: Rc<[Expected]>,
    faults: Vec<(Duration, Fault)>,
    picks: Rng,
    /// The address of the resolver.
    pub resolver: SocketAddr,
    /// The addresses of the upstream servers, in the order of the topology.
    pub upstreams: Vec<SocketAddr>,
    named: usize,
    dots: usize,
    clients: u64,
    /// [`START`], or two steps when a step is longer: in the first, every host starts.
    start: Duration,
}

impl World {
    /// A time from `from` up to `to`, drawn from the seed: when a fault happens, for a scenario where the seed
    /// picks it. The draws do not touch those of the hosts.
    pub fn pick(&mut self, from: Duration, to: Duration) -> Duration {
        let span = u64::try_from(to.saturating_sub(from).as_millis()).unwrap_or(u64::MAX);
        from + Duration::from_millis(self.picks.below(span.saturating_add(1)))
    }

    /// A number below `bound`, drawn from the seed like [`World::pick`]: which fault, or which host, in a
    /// scenario where the seed picks.
    pub fn choose(&mut self, bound: usize) -> usize {
        let bound = u64::try_from(bound).unwrap_or(u64::MAX);
        usize::try_from(self.picks.below(bound)).unwrap_or_default()
    }

    /// Makes `fault` at `at` of the run, in simulated time; faults at one time go in the order given. Each is
    /// recorded in the trace.
    pub fn fault(&mut self, at: Duration, fault: Fault) {
        self.faults.push((at, fault));
    }

    /// The simulation, to change the network or the hosts before the run in a way [`Fault`] does not say.
    pub fn sim(&mut self) -> &mut Sim<'static> {
        &mut self.sim
    }

    /// Adds a client host (`client-<n>`) that runs `body` with its [`Stub`]. An error from `body` fails the
    /// run.
    pub fn client<F, Fut>(&mut self, body: F)
    where
        F: FnOnce(Stub) -> Fut,
        Fut: Future<Output = turmoil::Result> + 'static,
    {
        let name = format!("client-{}", self.named);
        self.named += 1;
        let host = self.sim.lookup(name.as_str());
        self.add(name, host, body);
    }

    /// Adds a client host (`client-<n>`) that runs `body` with a bare [`Client`] and no stub: the oracle checks
    /// nothing, for scenarios about the client itself (its pools, its connections, its sockets) against servers it
    /// addresses on its own. An error from `body` fails the run.
    pub fn client_direct<F, Fut>(&mut self, body: F)
    where
        F: FnOnce(Client) -> Fut,
        Fut: Future<Output = turmoil::Result> + 'static,
    {
        let name = format!("client-{}", self.named);
        self.named += 1;
        let host = self.sim.lookup(name.as_str());
        self.clients += 1;
        let rng = Rc::new(RefCell::new(Rng::new(self.seed, self.clients)));
        let body = body(Client::new(rng, host, self.trace.clone()));
        let start = self.start;
        self.sim.client(name, async move {
            tokio::time::sleep(start).await;
            body.await
        });
    }

    /// Adds a DNS-over-TLS server host (`dot-<n>`, port [`dot::PORT`]) answering from `answers` with the
    /// certificate `presented`, and returns its address.
    pub fn dot_server(&mut self, answers: Answers, presented: Arc<Presented>) -> SocketAddr {
        let name = format!("dot-{}", self.dots);
        let host = self.sim.lookup(name.as_str());
        let rng = Rc::new(RefCell::new(Rng::new(self.seed, dot_stream(self.dots))));
        self.dots += 1;
        let (answers, trace) = (Rc::new(answers), self.trace.clone());
        self.sim.host(name, move || {
            dot::serve(
                Rc::clone(&answers),
                host,
                Arc::clone(&presented),
                Rc::clone(&rng),
                trace.clone(),
            )
        });
        SocketAddr::new(host, dot::PORT)
    }

    /// Adds a client host at the address `ip`: a scenario with many sources, in networks of its choice, for the
    /// resolver's access rules and limits. The addresses of the other hosts are 192.168.0.0/16 and up, in the
    /// order of their creation; pick `ip` outside it.
    pub fn client_at<F, Fut>(&mut self, ip: IpAddr, body: F)
    where
        F: FnOnce(Stub) -> Fut,
        Fut: Future<Output = turmoil::Result> + 'static,
    {
        self.add(ip, ip, body);
    }

    fn add<F, Fut>(&mut self, name: impl turmoil::ToIpAddr, host: IpAddr, body: F)
    where
        F: FnOnce(Stub) -> Fut,
        Fut: Future<Output = turmoil::Result> + 'static,
    {
        // The resolver's is the stream 0.
        self.clients += 1;
        let rng = Rc::new(RefCell::new(Rng::new(self.seed, self.clients)));
        let stub = Stub::new(
            Client::new(rng, host, self.trace.clone()),
            host,
            self.resolver,
            self.trace.clone(),
            Rc::clone(&self.expected),
        );
        let body = body(stub);
        let start = self.start;
        self.sim.client(name, async move {
            tokio::time::sleep(start).await;
            body.await
        });
    }

    /// Runs until every client has finished, making the faults at their times, and returns the events of the run.
    ///
    /// A panic of a host after the last client finished is not seen, and a task of a host that spins without
    /// waiting never lets the run end: the driver has none, and a hang is the signal.
    ///
    /// # Errors
    ///
    /// A client that failed, a host that failed or panicked in any of its tasks (a panic `dedensd`'s loop catches
    /// as in production, read from its counters), a run that lasts past its duration, or one that ends before the
    /// time of a fault: that fault would not have been tested.
    pub fn run(self) -> turmoil::Result<Vec<Event>> {
        self.run_counted().map(|(events, _)| events)
    }

    /// [`World::run`], and the counters of every host at the end: the metric a scenario holds a bound by, each
    /// named as Prometheus writes it, its labels sorted (`name{label=value,other=value}`).
    ///
    /// # Errors
    ///
    /// As [`World::run`].
    pub fn run_counted(self) -> turmoil::Result<(Vec<Event>, BTreeMap<String, u64>)> {
        // turmoil runs every host on this thread: a local recorder sees the counts of all.
        let recorder = DebuggingRecorder::new();
        let events = metrics::with_local_recorder(&recorder, || self.play())?;
        let mut counters = BTreeMap::new();
        let mut caught = Vec::new();
        for (key, .., value) in recorder.snapshotter().snapshot().into_vec() {
            let DebugValue::Counter(count) = value else {
                continue;
            };
            let name = counter_name(key.key());
            // Described, never registered at 0 (`dedensd`'s `isolate`): one listed has counted a panic.
            if CAUGHT.contains(&key.key().name()) {
                caught.push(name.clone());
            }
            *counters.entry(name).or_default() += count;
        }
        if caught.is_empty() {
            Ok((events, counters))
        } else {
            Err(format!("dedensd caught panics: {caught:?}").into())
        }
    }

    /// [`World::run`], but for the counters.
    fn play(mut self) -> turmoil::Result<Vec<Event>> {
        self.faults.sort_by_key(|(at, _)| *at);
        let mut faults = self.faults.into_iter().peekable();
        loop {
            let now = self.sim.elapsed();
            while let Some((_, fault)) = faults.next_if(|(at, _)| *at <= now) {
                fault.apply(&mut self.sim);
                let network = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
                self.trace.record_at(now, network, What::Fault(fault));
            }
            if self.sim.step()? {
                return match faults.next() {
                    None => Ok(self.trace.events()),
                    Some((at, fault)) => {
                        Err(format!("the run ended at {now:?}, before {fault:?} at {at:?}").into())
                    }
                };
            }
        }
    }
}

/// `key` as Prometheus writes it, its labels sorted: `name`, or `name{label=value,other=value}`.
fn counter_name(key: &metrics::Key) -> String {
    let mut labels: Vec<String> = (key.labels())
        .map(|label| format!("{}={}", label.key(), label.value()))
        .collect();
    if labels.is_empty() {
        return key.name().to_owned();
    }
    labels.sort();
    format!("{}{{{}}}", key.name(), labels.join(","))
}

/// Hosts the authoritative servers on `sim`: those answering from their answers, then those that are `dedensd`
/// ([`Topology::dedensd_at`], [`Topology::secondary_at`]), each with a stream of `seed` in that order.
fn host_authorities(
    sim: &mut Sim<'static>,
    (seed, trace, start): (Seed, &Trace, Duration),
    authorities: BTreeMap<IpAddr, Answers>,
    zones: BTreeMap<IpAddr, Dedensd>,
) {
    let rng = |n| Rc::new(RefCell::new(Rng::new(seed, authority_stream(n))));
    let held = authorities.len();
    for ((addr, answers), n) in authorities.into_iter().zip(0..) {
        let rng = rng(n);
        let (answers, trace) = (Rc::new(answers), trace.clone());
        sim.host(addr, move || {
            upstream::serve(Rc::clone(&answers), addr, Rc::clone(&rng), trace.clone())
        });
    }
    for ((addr, hosted), n) in zones.into_iter().zip(held..) {
        let build = match hosted {
            Dedensd::Serving(build) => build,
            Dedensd::Secondary { state_dir, zones } => {
                let (rng, trace) = (rng(n), trace.clone());
                sim.host(addr, move || {
                    let io = crate::io::Sim::new(Rc::clone(&rng), addr, trace.clone());
                    resolver::serve_secondary(io, (state_dir.clone(), start), zones.clone())
                });
                continue;
            }
        };
        let server = Resolver {
            upstreams: Vec::new(),
            trust: None,
            rng: rng(n),
            trace: trace.clone(),
            build,
            #[cfg(feature = "dnscrypt")]
            dnscrypt: None,
        };
        sim.host(addr, move || {
            let server = server.clone();
            async move { server.serve_dedensd(addr).await }
        });
    }
}

/// The streams of the seed: 0 is the resolver's, 1 and up the clients', [`DOTS`] and up the DNS-over-TLS servers',
/// [`AUTHORITIES`] and up the authoritative servers', [`PICKS`] the picks of the scenario, and those below it the
/// upstream servers'.
const PICKS: u64 = u64::MAX;

/// The stream of the first DNS-over-TLS server: halfway, far from the clients' and the upstream servers'.
const DOTS: u64 = 1 << 63;

/// The stream of the first authoritative server: halfway between the DNS-over-TLS servers' and the upstream ones'.
const AUTHORITIES: u64 = 3 << 62;

/// The stream of the authoritative server `n`, in the order of the addresses.
fn authority_stream(n: usize) -> u64 {
    AUTHORITIES + n as u64
}

/// The stream of the upstream server `n`.
fn upstream_stream(n: usize) -> u64 {
    PICKS - 1 - n as u64
}

/// The stream of the DNS-over-TLS server `n`.
fn dot_stream(n: usize) -> u64 {
    DOTS + n as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_two_hosts_share_a_stream() {
        let streams: Vec<u64> = (0..4)
            .map(upstream_stream)
            .chain((0..4).map(dot_stream))
            .chain((0..4).map(authority_stream))
            .chain([PICKS])
            .collect();
        let mut distinct = streams.clone();
        distinct.sort_unstable();
        distinct.dedup();
        assert_eq!(distinct.len(), streams.len(), "{streams:?}");
        // Apart from the resolver's (0) and the clients' (1 and up).
        assert!(streams.iter().all(|stream| *stream > u64::MAX / 2));
        // The authoritative servers' from theirs up, in the quarter between the DNS-over-TLS servers' and the
        // upstream ones'.
        let authorities = AUTHORITIES..upstream_stream(3);
        assert!(
            (0..4)
                .map(authority_stream)
                .all(|stream| authorities.contains(&stream))
        );
    }

    #[test]
    fn each_client_has_a_host_of_its_own() {
        let mut world = Topology::new().upstream(Answers::new()).build(Seed(1));
        world.client(async |_| Ok(()));
        world.client(async |_| Ok(()));
        assert_eq!(world.clients, 2);
        world.run().expect("the clients end");
    }

    #[test]
    fn a_panic_dedensd_caught_fails_the_run() {
        let mut world = Topology::new().upstream(Answers::new()).build(Seed(1));
        world.client(async |_| {
            metrics::counter!(CAUGHT[0], "listener" => "udp://").increment(1);
            Ok(())
        });
        let failure = world.run().expect_err("the counted panic fails the run");
        assert!(failure.to_string().contains(CAUGHT[0]), "{failure}");
    }

    #[test]
    fn a_run_counts_by_name_and_sorted_labels() {
        let mut world = Topology::new().upstream(Answers::new()).build(Seed(1));
        world.client(async |_| {
            metrics::counter!("plain").increment(2);
            for _ in 0..3 {
                metrics::counter!("labelled", "z" => "1", "a" => "2").increment(1);
            }
            Ok(())
        });
        let (_, counters) = world.run_counted().expect("the clients end");
        assert_eq!(counters.get("plain"), Some(&2));
        assert_eq!(counters.get("labelled{a=2,z=1}"), Some(&3));
    }

    #[test]
    fn choices_and_times_stay_in_range_and_follow_the_seed() {
        let mut world = Topology::new().build(Seed(5));
        let draws: Vec<usize> = (0..50).map(|_| world.choose(5)).collect();
        assert!(draws.iter().all(|draw| *draw < 5));
        assert!(draws.iter().any(|draw| *draw != draws[0]));
        let (from, to) = (Duration::from_secs(1), Duration::from_secs(2));
        assert!((0..50).all(|_| (from..=to).contains(&world.pick(from, to))));
        let mut again = Topology::new().build(Seed(5));
        assert_eq!(draws, (0..50).map(|_| again.choose(5)).collect::<Vec<_>>());
    }
}
