//! The resolver host: a [`Pipeline`] served over UDP and TCP, as `dedensd` serves it (D42, D43, D45, D46;
//! `apps/dedensd/src/serve/`: `start` and `answer`).
//!
//! The pipeline is the scenario's: [`Resolver::build`] makes a new one at each start of the host, as a restarted
//! `dedensd` has an empty cache. [`pipeline`] is the default, a cache and a forwarder. A cache the scenario builds
//! must keep `shards: 1` ([`pipeline_with`] forces it): the shard of a key follows from a hash that is random for each
//! process, so with more the entry a full cache evicts could change from one process to another (D133).
//!
//! Mirrored: the transport of each upstream query (plain DNS over the client's, DNS over TLS; D65), the forward
//! stage's timeout and tries for each, the client response timer and the stale reply it sends (D45), a failure of the query itself that abandons the question (D46), and the
//! connections `action: drop` refuses (D91).
//!
//! [`Resolver::serve_dedensd`] runs `dedensd`'s own serving loop instead, behind the `Io` seam (D182): what is left
//! out below is then in, save the threads, and the trace has none of the resolver's `Replied`, `Forwarded` and
//! `Stored`, which only this driver records.
//!
//! A recurse stage is served by [`Resolver::serve_dedensd`] only: its queries go to the authoritative servers through
//! `dedensd`'s transport and the queries in flight it shares (D195); this driver stops at one (D133).
//!
//! Left out (D133): socket pools, the inboxes of D108, connection reuse and idle timeouts (a connection's queries
//! are answered one after the other, in order), the shared flights of D86, the cap on connections and on
//! upstream queries, the line of the queries that wait for the validation allowance (D186: a query parked is given
//! up at once, as past its wait), the few reading tasks of `dedensd` (here one task answers each datagram, so none is ever
//! waiting for a reader), compio's timers (tokio's, which turmoil advances, stand in) and threads.

use std::cell::RefCell;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::pin::pin;
use std::rc::Rc;
use std::sync::Arc;

use compio::rustls::pki_types::ServerName;
use dedens_cache::{Cache, Config};
use dedens_net::client::Server as Target;
use dedens_net::exchange::Options;
use dedens_net::tls::Trust;
use dedens_proto::Transport;
use dedens_server::{Clock, Forward, Pipeline, Server, Stage, Step, Upstream, Validating, Via};
use tokio::time::{Instant, timeout_at};
use turmoil::net::TcpStream;

use crate::client::{Carrier, Client};
use crate::framing;
use crate::io::{Sim, SimListener};
use crate::port::{Arrival, PORT, Port};
use crate::seed::Rng;
use crate::trace::{Trace, What};

/// The size of the buffer a reply is made in: the largest message.
const OUT: usize = 65535;

/// Makes the pipeline of a start of the resolver from its upstream servers.
pub type Build = Rc<dyn Fn(&[Server]) -> Pipeline>;

/// The default pipeline: a cache of the default configuration and a forwarder to `upstreams`.
///
/// # Panics
///
/// With no upstream server.
#[must_use]
pub fn pipeline(upstreams: &[Server]) -> Pipeline {
    pipeline_with(Config::default(), upstreams)
}

/// A cache of `config`, in one shard whatever `config` says, and a forwarder to `upstreams`.
///
/// # Panics
///
/// With no upstream server, or a configuration the cache refuses.
#[must_use]
pub fn pipeline_with(config: Config, upstreams: &[Server]) -> Pipeline {
    let forward =
        Forward::new(upstreams.iter().cloned()).expect("an upstream server to forward to");
    pipeline_forwarding(config, forward)
}

/// A cache of `config`, in one shard whatever `config` says, then `forward`: for a scenario that sets the forward
/// stage's timeout and tries ([`Forward::with_timeout`], [`Forward::with_tries`]).
///
/// # Panics
///
/// With a configuration the cache refuses.
#[must_use]
pub fn pipeline_forwarding(mut config: Config, forward: Forward) -> Pipeline {
    config.shards = 1;
    let cache = Cache::new(config).expect("the cache's configuration is valid");
    Pipeline::new(vec![Stage::Cache(Arc::new(cache)), Stage::Forward(forward)])
}

/// [`pipeline`] whose forward stage validates (D77) as `validating` says: its clock is [`wall_clock`] when it is
/// made with it.
///
/// # Panics
///
/// With no upstream server.
#[must_use]
pub fn pipeline_validating(upstreams: &[Server], validating: Validating) -> Pipeline {
    let forward = Forward::new(upstreams.iter().cloned())
        .expect("an upstream server to forward to")
        .validating(validating);
    pipeline_forwarding(Config::default(), forward)
}

/// The wall clock of a host, in seconds since the epoch of the run ([`Topology::epoch`](crate::topology::Topology::epoch)):
/// what a validating stage reads in place of the system time, as `dedensd` does (D77).
#[must_use]
pub fn wall_clock() -> Clock {
    Arc::new(crate::io::wall_seconds)
}

/// The resolver's settings, and what its software starts from.
#[derive(Clone)]
pub struct Resolver {
    /// The upstream servers, asked in turn.
    pub upstreams: Vec<Server>,
    /// The certificate authorities its TLS connections trust, with a DNS-over-TLS upstream server.
    pub trust: Option<Trust>,
    /// Its IDs, shared between its starts.
    pub rng: Rc<RefCell<Rng>>,
    /// The events of the run.
    pub trace: Trace,
    /// Makes the pipeline of each start.
    pub build: Build,
    /// The `DNSCrypt` provider `dedensd`'s loop answers as, instead of plain DNS ([`Topology::dnscrypt`]).
    ///
    /// [`Topology::dnscrypt`]: crate::topology::Topology::dnscrypt
    #[cfg(feature = "dnscrypt")]
    pub dnscrypt: Option<Provider>,
}

/// A `DNSCrypt` provider (D99): the name its certificates are asked under, the seed of its signing key, and the Unix
/// time its host starts at (the run's epoch), from which its short-term keys are dated.
#[cfg(feature = "dnscrypt")]
#[derive(Debug, Clone)]
pub struct Provider {
    /// The provider name, `2.dnscrypt-cert.…`.
    pub name: Arc<str>,
    /// The Ed25519 seed of the signing key; the stamp's key is the one it makes.
    pub seed: [u8; 32],
    /// Seconds since 1970 when the host starts.
    pub unix: u64,
}

impl fmt::Debug for Resolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Resolver")
            .field("upstreams", &self.upstreams)
            .finish_non_exhaustive()
    }
}

/// What the tasks of one start share.
#[derive(Debug)]
struct Shared {
    pipeline: Pipeline,
    client: Client,
    /// Seconds since the start of the host are the clock of the cache, as `dedensd`'s `now`.
    started: Instant,
    host: IpAddr,
    trace: Trace,
}

impl Resolver {
    /// The software of the resolver host as `dedensd` serves a plain listener: its loop of UDP and TCP on port 53,
    /// on [`Sim`], until the host crashes (D182).
    ///
    /// # Errors
    ///
    /// A socket that fails to bind.
    pub async fn serve_dedensd(&self, host: IpAddr) -> turmoil::Result {
        let io = Sim::new(Rc::clone(&self.rng), host, self.trace.clone());
        let (udp, tcp) = bind(&io).await?;
        let pipeline = (self.build)(&self.upstreams);
        let trust = self.trust.clone().unwrap_or_default();
        #[cfg(feature = "dnscrypt")]
        if let Some(provider) = &self.dnscrypt {
            let provider = dedensd::SimulatedProvider {
                name: &provider.name,
                seed: &provider.seed,
                unix: provider.unix,
            };
            dedensd::simulated_dnscrypt(io, udp, tcp, pipeline, trust, &provider).await?;
            return Ok(());
        }
        dedensd::simulated(io, udp, tcp, pipeline, trust).await;
        Ok(())
    }
}

/// The UDP socket and the TCP listener of port 53 on `io`'s host.
async fn bind(io: &Sim) -> turmoil::Result<(<Sim as dedens_net::io::Io>::Udp, SimListener)> {
    let port = SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, PORT));
    let udp = dedens_net::io::Io::udp_bind(io, port).await?;
    Ok((udp, SimListener::bind(port).await?))
}

/// The software of an authoritative host serving the secondary `zones` kept in `state_dir`, as `dedensd` does: its
/// secondaries' task and its loop of UDP and TCP on port 53, on `io`, until the host crashes (D219). Both start
/// `start` after the ports are bound, as the clients do: the queries of the first refresh would be lost to a
/// primary not bound yet, those of a client wait in the bound ports.
///
/// # Errors
///
/// A socket that fails to bind, or zones `dedensd` refuses.
pub(crate) async fn serve_secondary(
    io: Sim,
    (state_dir, start): (std::path::PathBuf, std::time::Duration),
    zones: Vec<dedensd::SimulatedZone>,
) -> turmoil::Result {
    let (udp, tcp) = bind(&io).await?;
    tokio::time::sleep(start).await;
    dedensd::simulated_secondary(io, udp, tcp, state_dir, zones).await?;
    Ok(())
}

impl Resolver {
    /// The software of the resolver host: serves port 53 until the host crashes.
    ///
    /// # Errors
    ///
    /// A socket that fails, or a task that panics.
    pub async fn serve(&self, host: IpAddr) -> turmoil::Result {
        let client = Client::new(Rc::clone(&self.rng), host, self.trace.clone());
        let shared = Rc::new(Shared {
            pipeline: (self.build)(&self.upstreams),
            client: match &self.trust {
                Some(trust) => client.trusting(trust.clone()),
                None => client,
            },
            started: Instant::now(),
            host,
            trace: self.trace.clone(),
        });
        let mut port = Port::bind(host).await?;
        loop {
            match port.next().await? {
                Arrival::Datagram { wire, from } => {
                    let shared = Rc::clone(&shared);
                    let socket = port.udp();
                    port.spawn(async move {
                        let mut out = vec![0; OUT];
                        let step = shared.pipeline.query(
                            &wire,
                            Transport::Udp,
                            from.ip(),
                            shared.now(),
                            &mut out,
                        );
                        shared
                            .start(step, Transport::Udp, &mut out, async |reply: &[u8]| {
                                socket.send_to(reply, from).await.ok();
                            })
                            .await;
                    });
                }
                Arrival::Connection { stream, peer } => {
                    // `action: drop` (D91): no reply, and no connection kept.
                    if shared.pipeline.drops(peer.ip()) {
                        drop(stream);
                        continue;
                    }
                    port.spawn(connection(Rc::clone(&shared), stream, peer));
                }
            }
        }
    }
}

/// Answers the queries of a connection, one after the other, until it closes or a reply cannot be written.
async fn connection(shared: Rc<Shared>, mut stream: TcpStream, peer: SocketAddr) {
    let mut out = vec![0; OUT];
    while let Ok(query) = framing::read(&mut stream).await {
        let step = shared
            .pipeline
            .query(&query, Transport::Tcp, peer.ip(), shared.now(), &mut out);
        let mut broken = false;
        shared
            .start(step, Transport::Tcp, &mut out, async |reply: &[u8]| {
                broken |= framing::write(&mut stream, reply).await.is_err();
            })
            .await;
        if broken {
            return;
        }
    }
}

impl Shared {
    /// Seconds since the host started, as `dedensd`'s `now()`.
    fn now(&self) -> u32 {
        u32::try_from(self.started.elapsed().as_secs()).unwrap_or(u32::MAX)
    }

    /// The entries and bytes of the cache, if the pipeline has one.
    fn held(&self) -> Option<(usize, usize)> {
        self.pipeline.stages().iter().find_map(|stage| match stage {
            Stage::Cache(cache) => Some((cache.len(), cache.used())),
            _ => None,
        })
    }

    /// Hands `reply` to `deliver`, and notes it.
    async fn send(
        &self,
        transport: Transport,
        reply: &[u8],
        stale: bool,
        deliver: &mut impl AsyncFnMut(&[u8]),
    ) {
        self.trace
            .record(self.host, What::Replied { transport, stale });
        deliver(reply).await;
    }

    /// Carries out the first `step` of a query that came over `transport`: replies are handed to `deliver`, made
    /// in `out`.
    async fn start(
        &self,
        step: Step,
        transport: Transport,
        out: &mut [u8],
        mut deliver: impl AsyncFnMut(&[u8]),
    ) {
        let upstream = match step {
            // No secondary zone is simulated: dedensd's own thread refreshes it (D217).
            Step::Reply(len) | Step::Notify(len, _) => {
                self.send(transport, &out[..len], false, &mut deliver).await;
                return;
            }
            // No zone transfer is simulated: dedensd's connections stream them (D214).
            Step::Drop | Step::Transfer(_) => return,
            // The cached answer goes out, then the cache is refreshed.
            Step::Refresh(len, upstream) => {
                self.send(transport, &out[..len], false, &mut deliver).await;
                upstream
            }
            Step::Upstream(upstream) => upstream,
            Step::Resolve(_) => recursion(),
            Step::Update(_) => update(),
            // Given up at once: the line of D186 is left out.
            Step::Park(parked) => {
                if let Step::Reply(len) = self.pipeline.shed(parked, self.now(), out) {
                    self.send(transport, &out[..len], false, &mut deliver).await;
                }
                return;
            }
        };
        self.answer(upstream, transport, out, deliver).await;
    }

    /// Asks the upstream servers for `upstream` in turn, as `dedensd`'s `answer`: each with the forward stage's
    /// timeout and tries, `0x20` bits when [`Upstream::random_case`] (D184), EDNS kept (a response without it would
    /// be stored for clients asking for DNSSEC records, RFC 3225), until the pipeline has a reply or none. When the client response timer runs out first,
    /// expired data goes out and resolution goes on (D45, RFC 8767 §5).
    async fn answer(
        &self,
        mut upstream: Box<Upstream>,
        transport: Transport,
        out: &mut [u8],
        mut deliver: impl AsyncFnMut(&[u8]),
    ) {
        let mut options = Options::default();
        (options.timeout, options.tries) = upstream.patience();
        options.edns_fallback = false;
        let mut stale_at = upstream.stale_after().map(|after| Instant::now() + after);
        loop {
            let (server, carrier) = target(upstream.server(), transport);
            self.trace.record(
                self.host,
                What::Forwarded {
                    server: server.addr,
                    transport: carrier.into(),
                },
            );
            let bits = upstream
                .random_case(carrier.into())
                .then(|| self.client.random_case())
                .transpose();
            let result = 'ask: {
                options.random_case = match bits {
                    Ok(bits) => bits,
                    Err(error) => break 'ask Err(error),
                };
                let mut exchange =
                    pin!(
                        self.client
                            .exchange(upstream.request(), server, carrier, &options)
                    );
                if let Some(at) = stale_at {
                    // A reborrow: the exchange goes on after the timer.
                    if let Ok(done) = timeout_at(at, exchange.as_mut()).await {
                        break 'ask done;
                    }
                    stale_at = None;
                    if let Some(len) = self.pipeline.stale(&mut upstream, self.now(), out) {
                        self.send(transport, &out[..len], true, &mut deliver).await;
                    }
                }
                exchange.await
            };
            let before = self.held();
            let step = match result {
                Ok(response) => {
                    self.pipeline
                        .receive(upstream, Some(&response.wire), self.now(), out)
                }
                // Not sent: the failure is local (`ClientError::is_local`, D46).
                Err(error) if error.is_local() => self.pipeline.abandon(&upstream, out),
                Err(_) => self.pipeline.receive(upstream, None, self.now(), out),
            };
            let after = self.held();
            if after != before
                && let Some((entries, bytes)) = after
            {
                self.trace
                    .record(self.host, What::Stored { entries, bytes });
            }
            match step {
                Step::Reply(len) | Step::Refresh(len, _) => {
                    self.send(transport, &out[..len], false, &mut deliver).await;
                    return;
                }
                // `receive` does not park: the query was admitted; nor transfers a zone, nor takes a NOTIFY.
                Step::Drop | Step::Park(_) | Step::Transfer(_) | Step::Notify(..) => return,
                Step::Upstream(next) => upstream = next,
                // `receive` answers for a forward stage, never a recurse one.
                Step::Resolve(_) => recursion(),
                Step::Update(_) => update(),
            }
        }
    }
}

/// Stops the run at an UPDATE, which this driver does not make: [`Resolver::serve_dedensd`] does (D216).
///
/// # Panics
///
/// Always.
#[expect(
    clippy::panic,
    reason = "a pipeline the driver cannot serve is a broken scenario"
)]
fn update() -> ! {
    panic!("the driver makes no update: use Resolver::serve_dedensd (D216)")
}

/// Stops the run at a resolution from the root, which this driver does not serve: [`Resolver::serve_dedensd`] does.
///
/// # Panics
///
/// Always.
#[expect(
    clippy::panic,
    reason = "a pipeline the driver cannot serve is a broken scenario"
)]
fn recursion() -> ! {
    panic!("the driver serves no recurse stage: use Resolver::serve_dedensd (D195)")
}

/// How the client reaches `server` for a query that came over `client`, as `dedensd`'s `target` (D65): a plain
/// server over UDP for a query over UDP and over TCP otherwise, a DNS-over-TLS one over TLS, its certificate to
/// hold the name of `server`.
///
/// # Panics
///
/// With a server over QUIC, HTTPS or `DNSCrypt`: they stay on compio (D133), and the run stops rather than ask them in clear.
#[expect(
    clippy::panic,
    reason = "a pipeline the driver cannot forward for is a broken scenario"
)]
fn target(server: &Server, client: Transport) -> (Target, Carrier) {
    match &server.via {
        Via::Plain if client == Transport::Udp => (Target::from(server.addr), Carrier::Udp),
        Via::Plain => (Target::from(server.addr), Carrier::Tcp),
        Via::Tls(name) => {
            let name = name
                .as_deref()
                .and_then(|name| ServerName::try_from(name).ok())
                .map(|name| name.to_owned());
            let target = Target {
                name,
                ..Target::from(server.addr)
            };
            (target, Carrier::Tls)
        }
        Via::Quic(_) | Via::Https { .. } | Via::Dnscrypt { .. } | Via::Odoh { .. } => panic!(
            "the driver forwards over plain DNS and TLS only, not {:?} (D133)",
            server.via
        ),
    }
}
