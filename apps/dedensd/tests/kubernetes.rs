//! The `kubernetes` zone source (D227): `dedensd` serving the cluster domain of the Kubernetes DNS specification
//! (`kubernetes/dns` `docs/specification.md` §2) from a loopback API server replaying the captures of a kind cluster
//! (D220). Before the lists, SERVFAIL with EDE 14, Not Ready (RFC 8914 §4.15), and `/readyz` 503; then the answers,
//! a watched change served within the debounce, transferred whole and by its changes (RFC 5936 §2.2, RFC 1995 §4)
//! and notified (RFC 1996 §4.2).

use std::collections::BTreeMap;
use std::net::{SocketAddr, UdpSocket};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use dedens_kubernetes::Debounce;
use dedens_net::transfer::Transfer;
use dedens_net::transfer::stream::Asked;
use dedens_proto::edns::{EdnsOption, InfoCode};
use dedens_proto::{Message, Opcode, Question, Rcode, RecordType, Serial};
use dedens_testkit::certificates::certificates;
use dedens_testkit::kubernetes::golden::{Answer, Run, compare};
use dedens_testkit::kubernetes::{MINORS, Request, coredns};
use dedensd::kubernetes::Resource;

use crate::health::{health, probe};
use crate::transfer::{received, whole};
use crate::util::kubernetes::{Api, MINOR, Reply, Watches, capture, kubeconfig, listed, tls};
use crate::util::{Server, ask_udp};

/// The cluster domain of the captures.
const ZONE: &str = "cluster.local.";

/// The Service every cluster has, and its cluster IP in the captures.
const KUBERNETES: (&str, &str) = ("kubernetes.default.svc.cluster.local.", "10.96.0.1");

/// The Service the first event of the captured watch of Services adds, and its cluster IP.
const ADDED: (&str, &str) = ("added.labelled.svc.cluster.local.", "10.96.241.237");

/// How long a state the source reaches is waited for.
const PATIENCE: Duration = Duration::from_secs(20);

/// An API server and the kubeconfig that reaches it, with the certificates both use.
struct Cluster {
    api: Api,
    dir: tempfile::TempDir,
}

impl Cluster {
    /// The API server answering by `answer`, its kubeconfig written.
    fn start(answer: impl Fn(&Seen) -> Reply + Send + Sync + 'static) -> Self {
        let (ca, client) = (certificates(), certificates());
        let api = Api::start(tls(&ca, Some(&client.ca)), move |seen| {
            answer(&Seen {
                resource: seen.resource(),
                watch: seen.watch(),
            })
        });
        let dir = tempfile::tempdir().expect("a directory");
        std::fs::write(
            dir.path().join("kubeconfig"),
            kubeconfig(api.addr, &ca, &client),
        )
        .expect("the kubeconfig written");
        Self { api, dir }
    }

    /// `dedensd` started on this cluster, its zones waiting `startup_timeout_ms` for the lists, notifying
    /// `notified`.
    fn server(&self, startup_timeout_ms: u64, notified: SocketAddr) -> Server {
        let kubeconfig = self.dir.path().join("kubeconfig");
        Server::configured(|listen| configured(listen, &kubeconfig, startup_timeout_ms, notified))
    }

    /// The lists of `resource` asked so far.
    fn lists(&self, resource: Resource) -> usize {
        (self.api.seen().iter())
            .filter(|seen| !seen.watch() && seen.resource() == resource)
            .count()
    }
}

/// What a test's API server is asked: of which resource, a watch or a list.
struct Seen {
    resource: Resource,
    watch: bool,
}

/// A configuration of `dedensd` serving the cluster domain and its IPv4 reverse zone of the kubeconfig at
/// `kubeconfig`, its name server addressed by the Service `kube-dns`, transferred to the loopback address and notified
/// to `notified`, with a health listener.
fn configured(
    listen: &str,
    kubeconfig: &Path,
    startup_timeout_ms: u64,
    notified: SocketAddr,
) -> String {
    format!(
        "listen: ['{listen}']\nhealth: '127.0.0.1:0'\nkubernetes:\n  kubeconfig: '{}'\n  context: kind-dedens\n\
         pipeline: [zones]\nstages:\n  zones:\n    type: authoritative\n    zones:\n\
         \x20     - {{name: cluster.local, \
         kubernetes: {{ns_service: {{namespace: kube-system, name: kube-dns}}, startup_timeout_ms: {startup_timeout_ms}}}, \
         transfer: [{{networks: ['127.0.0.0/8']}}], notify_to: [{{address: '{notified}'}}]}}\n\
         \x20     - {{name: 96.10.in-addr.arpa, kubernetes: {{reverse_of: cluster.local}}}}\n",
        kubeconfig.display()
    )
}

/// Waits until `flag` is set.
fn waits(flag: &AtomicBool) {
    while !flag.load(Ordering::Relaxed) {
        thread::sleep(Duration::from_millis(20));
    }
}

/// The reply of `server` to `name` and `qtype`.
fn ask(server: &Server, name: &str, qtype: RecordType) -> Message<'static> {
    let mut query = Message::query(1, Question::new(name.parse().expect("a name"), qtype));
    query.edns = Some(dedens_proto::edns::Edns::default());
    ask_udp(server.addr, &query.to_vec().expect("a query fits"))
}

/// The records of the answer of `reply`, as text.
fn answers(reply: &Message<'_>) -> Vec<String> {
    reply.answer.iter().map(ToString::to_string).collect()
}

/// Whether `reply` is SERVFAIL with EDE 14, Not Ready, alone.
fn not_ready(reply: &Message<'_>) -> bool {
    let options = reply.edns.iter().flat_map(|edns| &edns.options);
    reply.rcode() == Rcode::SERVFAIL
        && reply.answer.is_empty()
        && options
            .filter_map(|option| match option {
                EdnsOption::Ede(e) => Some(e.code),
                _ => None,
            })
            .eq([InfoCode::NOT_READY])
}

/// Whether `server` answers `name` with the address `address`.
fn resolves(server: &Server, (name, address): (&str, &str)) -> bool {
    let reply = ask(server, name, RecordType::A);
    reply.rcode() == Rcode::NOERROR
        && answers(&reply)
            .iter()
            .any(|record| record.ends_with(address))
}

/// Waits until `done`, at most [`PATIENCE`]: how long it took.
fn until(what: &str, mut done: impl FnMut() -> bool) -> Duration {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < PATIENCE, "{what}");
        thread::sleep(Duration::from_millis(20));
    }
    start.elapsed()
}

/// The response to `GET /readyz`.
fn ready(health: SocketAddr) -> String {
    probe(health, b"GET /readyz HTTP/1.1\r\n\r\n")
}

/// The serial of the cluster domain `server` transfers whole.
fn serial(server: &Server) -> u32 {
    whole(received(server.addr, ZONE, Asked::Axfr(None)))
        .soa()
        .serial
}

/// A NOTIFY of the cluster domain on `socket`, within [`PATIENCE`]. The sender's port is not known, so the socket is
/// not connected: a datagram that is no DNS message is a stray of the kind [`crate::util::udp_to`] names, skipped.
fn notified(socket: &UdpSocket) -> bool {
    let mut buf = [0; 512];
    let start = Instant::now();
    while start.elapsed() < PATIENCE {
        let Ok(len) = socket.recv(&mut buf) else {
            continue;
        };
        let Ok(notify) = Message::decode(&buf[..len]) else {
            continue;
        };
        let notify = notify.message;
        if notify.header.opcode == Opcode::NOTIFY
            && notify
                .questions
                .first()
                .map(|question| question.name.to_string())
                == Some(ZONE.to_owned())
        {
            return true;
        }
    }
    false
}

/// A UDP socket to be notified on.
fn listener() -> UdpSocket {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("bound");
    socket
        .set_read_timeout(Some(Duration::from_millis(200)))
        .expect("a timeout");
    socket
}

/// D227, RFC 8914 §4.15: before the lists, the cluster domain is SERVFAIL with EDE 14 and `/readyz` 503 naming the
/// gate; once listed, the Services answer, the reverse zone's PTR too, and the gate opens. A transfer from a serial
/// this process never built is the zone whole (D214).
#[test]
fn d227_rfc8914_4_15_not_ready_until_the_lists_then_answered() {
    let open = Arc::new(AtomicBool::new(false));
    let released = Arc::clone(&open);
    let cluster = Cluster::start(move |seen| {
        if seen.watch {
            return Reply::Held;
        }
        waits(&released);
        Reply::Whole(listed(MINOR, seen.resource))
    });
    let mut server = cluster.server(0, listener().local_addr().expect("an address"));
    let health = health(&mut server);

    assert!(not_ready(&ask(&server, KUBERNETES.0, RecordType::A)));
    let refused = ready(health);
    assert!(refused.starts_with("HTTP/1.1 503 "), "{refused}");
    assert!(refused.contains("kubernetes"), "{refused}");

    open.store(true, Ordering::Relaxed);
    let built = server.event("Kubernetes zone built").expect("built");
    assert_eq!(built["fields"]["synced"], true, "{built}");
    // Neither the startup timeout nor an `ns_service` without address: no warning of the source (root's is CI's).
    let warned = |line: &String| {
        line.contains(r#""level":"WARN""#) && line.contains(r#""target":"dedensd::kubernetes"#)
    };
    assert!(!server.stderr().iter().any(warned), "{:?}", server.stderr());
    until("the Service answered", || resolves(&server, KUBERNETES));
    until("the gate opened", || {
        ready(health).starts_with("HTTP/1.1 200 ")
    });
    let reply = ask(&server, "1.0.96.10.in-addr.arpa.", RecordType::PTR);
    assert_eq!(reply.rcode(), Rcode::NOERROR);
    assert!(
        answers(&reply)
            .iter()
            .any(|record| record.ends_with(&format!("PTR\t{}", KUBERNETES.0))),
        "{reply:?}"
    );
    let missing = ask(&server, "nothing.default.svc.cluster.local.", RecordType::A);
    assert_eq!(missing.rcode(), Rcode::NXDOMAIN);
    // D224 on the generated zone: a namespace held is NODATA, one not held the zone's NXDOMAIN, a pod name its address.
    let namespace = ask(&server, "default.svc.cluster.local.", RecordType::A);
    assert_eq!(
        (namespace.rcode(), namespace.answer.len()),
        (Rcode::NOERROR, 0)
    );
    let unknown = ask(&server, "nothing.svc.cluster.local.", RecordType::A);
    assert_eq!(unknown.rcode(), Rcode::NXDOMAIN);
    assert!(resolves(
        &server,
        ("192-0-2-1.default.pod.cluster.local.", "192.0.2.1")
    ));

    let unknown = received(server.addr, ZONE, Asked::Ixfr(Serial::new(1)));
    assert_eq!(whole(unknown).soa().serial, serial(&server));
}

/// D227: past the startup timeout the lists that came serve, but the Services not listed, the zone stays SERVFAIL
/// with EDE 14 and the gate closed: an empty zone would deny every Service.
#[test]
fn d227_past_the_startup_timeout_without_the_services_still_not_ready() {
    let cluster = Cluster::start(move |seen| match (seen.watch, seen.resource) {
        (true, _) => Reply::Held,
        (false, Resource::Services) => {
            waits(&AtomicBool::new(false));
            Reply::Held
        }
        (false, resource) => Reply::Whole(listed(MINOR, resource)),
    });
    let mut server = cluster.server(100, listener().local_addr().expect("an address"));
    let health = health(&mut server);
    until("the other lists asked", || {
        cluster.lists(Resource::EndpointSlices) > 0 && cluster.lists(Resource::Namespaces) > 0
    });
    thread::sleep(Duration::from_secs(2));

    assert!(not_ready(&ask(&server, KUBERNETES.0, RecordType::A)));
    assert!(ready(health).starts_with("HTTP/1.1 503 "));
    assert!(
        !server
            .stderr()
            .iter()
            .any(|line| line.contains("Kubernetes zone built")),
        "{:?}",
        server.stderr()
    );
}

/// D227: a bound of the mirror hit is warned, naming the resource left out, a bound of the version too, and the zone
/// served all the same.
#[test]
fn d227_a_bound_hit_is_warned() {
    let cluster = Cluster::start(|seen| {
        if seen.watch {
            Reply::Held
        } else {
            Reply::Whole(listed(MINOR, seen.resource))
        }
    });
    let kubeconfig = cluster.dir.path().join("kubeconfig");
    let notified = listener().local_addr().expect("an address");
    let mut server = Server::configured(|listen| {
        configured(listen, &kubeconfig, 0, notified).replace(
            "startup_timeout_ms: 0}",
            "startup_timeout_ms: 0, bounds: {namespaces: 1, endpoints: 1}}",
        )
    });
    server.event("Kubernetes zone built").expect("built");
    let hit: Vec<_> = (server.stderr().into_iter())
        .filter(|line| line.contains("bound is hit"))
        .collect();
    let [warned] = &hit[..] else {
        unreachable!("not one warning: {hit:?}");
    };
    assert!(warned.contains(r#""resource":"namespaces""#), "{warned}");
    let left = |line: &String| line.contains("bounds left records out");
    assert!(server.stderr().iter().any(left), "{:?}", server.stderr());
    until("the Service answered", || resolves(&server, KUBERNETES));
}

/// D227, RFC 1995 §4, RFC 1996 §4.2: a watched change served within the debounce, notified, and transferred by its
/// changes from the version before; then a watch answered `410 Gone` relists, the zone served meanwhile, the
/// relisted Services replacing those held.
#[test]
fn d227_rfc1995_4_a_watched_change_is_served_notified_and_transferred() {
    let (change, gone) = (
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
    );
    let (changed, expired) = (Arc::clone(&change), Arc::clone(&gone));
    let body = capture("services-watch").body;
    let added = body
        .split_inclusive(|&byte| byte == b'\n')
        .next()
        .expect("an event")
        .to_vec();
    let watches = Watches::default();
    let cluster = Cluster::start(move |seen| match (seen.watch, seen.resource) {
        (false, resource) => Reply::Whole(listed(MINOR, resource)),
        (true, Resource::Services) => match watches.next(Resource::Services) {
            0 => {
                waits(&changed);
                Reply::Closed(added.clone())
            }
            1 => {
                waits(&expired);
                Reply::Closed(capture("endpointslices-watch-expired").body)
            }
            _ => Reply::Held,
        },
        (true, _) => Reply::Held,
    });
    let socket = listener();
    let mut server = cluster.server(0, socket.local_addr().expect("an address"));
    let health = health(&mut server);
    server.event("Kubernetes zone built").expect("built");
    until("the Service answered", || resolves(&server, KUBERNETES));
    let first = serial(&server);
    assert_eq!(
        ask(&server, ADDED.0, RecordType::A).rcode(),
        Rcode::NXDOMAIN
    );
    while socket.recv(&mut [0; 512]).is_ok() {}

    change.store(true, Ordering::Relaxed);
    let took = until("the change served", || resolves(&server, ADDED));
    let debounce = Debounce::default();
    let bound = debounce.max + debounce.min_interval + Duration::from_secs(1);
    assert!(took < bound, "{took:?}");
    assert!(notified(&socket), "no NOTIFY");
    let next = serial(&server);
    assert!(
        Serial::new(next) > Serial::new(first),
        "{first} then {next}"
    );
    let Transfer::Incremental(changesets) =
        received(server.addr, ZONE, Asked::Ixfr(Serial::new(first)))
    else {
        unreachable!("not the changes");
    };
    let [changeset] = &changesets[..] else {
        unreachable!("not one changeset: {changesets:?}");
    };
    assert_eq!(
        (changeset.from_serial(), changeset.to_serial()),
        (Serial::new(first), Serial::new(next))
    );
    let added: Vec<_> = changeset.added().iter().map(ToString::to_string).collect();
    assert!(
        added
            .iter()
            .any(|record| record.starts_with(ADDED.0) && record.ends_with(ADDED.1)),
        "{added:?}"
    );

    gone.store(true, Ordering::Relaxed);
    until("the Services relisted", || {
        cluster.lists(Resource::Services) >= 2
    });
    until("the relist served", || {
        ask(&server, ADDED.0, RecordType::A).rcode() == Rcode::NXDOMAIN
    });
    assert!(resolves(&server, KUBERNETES));
    assert!(ready(health).starts_with("HTTP/1.1 200 "));
}

/// Writes `from` as `to` in the configuration of `server`, which must hold it, and reloads.
fn rewrite(server: &mut Server, from: &str, to: &str) {
    let text = std::fs::read_to_string(&server.config).expect("the configuration");
    let changed = text.replace(from, to);
    assert_ne!(text, changed, "the setting written");
    std::fs::write(&server.config, changed).expect("the configuration written");
    server.hang_up();
}

/// D227, RFC 1995 §4: a settings change at a reload starts a source listing anew, which goes on from the last
/// version: its serial ahead, an IXFR from the last serial answered by the changes. The old source's watches close,
/// and the old version answers, the gate open, while the new source's Services list is held. The change leaves the
/// records as they are: one changing them all (a TTL) is answered whole, the shorter answer (`dedens-server`
/// `transfer.rs`).
#[test]
fn d227_rfc1995_4_a_settings_change_goes_on_from_the_last_version() {
    let (release, lists) = (
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicUsize::new(0)),
    );
    let (released, counted) = (Arc::clone(&release), Arc::clone(&lists));
    let cluster = Cluster::start(move |seen| match (seen.watch, seen.resource) {
        (true, _) => Reply::Held,
        (false, Resource::Services) => {
            // The first list at once; the next, of the source started again, held.
            if counted.fetch_add(1, Ordering::Relaxed) > 0 {
                waits(&released);
            }
            Reply::Whole(listed(MINOR, Resource::Services))
        }
        (false, resource) => Reply::Whole(listed(MINOR, resource)),
    });
    let mut server = cluster.server(0, listener().local_addr().expect("an address"));
    let health = health(&mut server);
    server.event("Kubernetes zone built").expect("built");
    until("the Service answered", || resolves(&server, KUBERNETES));
    let first = serial(&server);
    assert_eq!(cluster.api.closed(), 0, "the watches held");

    rewrite(
        &mut server,
        "startup_timeout_ms: 0}",
        "startup_timeout_ms: 0, bounds: {namespaces: 99999}}",
    );
    until("the Services listed anew", || {
        cluster.lists(Resource::Services) == 2
    });
    // The old source's three watches close once it is dropped; the new one's Services list is held.
    until("the old watches closed", || cluster.api.closed() >= 3);
    assert!(ready(health).starts_with("HTTP/1.1 200 "), "the gate open");
    assert!(resolves(&server, KUBERNETES), "the old version answers");
    assert_eq!(serial(&server), first, "no version yet");

    release.store(true, Ordering::Relaxed);
    server.event("Kubernetes zone built").expect("built again");
    until("the next version served", || serial(&server) != first);
    assert_eq!(cluster.lists(Resource::Services), 2, "listed anew once");
    assert!(ready(health).starts_with("HTTP/1.1 200 "));
    let next = serial(&server);
    assert!(
        Serial::new(next) > Serial::new(first),
        "{first} then {next}"
    );
    let Transfer::Incremental(changesets) =
        received(server.addr, ZONE, Asked::Ixfr(Serial::new(first)))
    else {
        unreachable!("not the changes");
    };
    let [changeset] = &changesets[..] else {
        unreachable!("not one changeset: {changesets:?}");
    };
    assert_eq!(
        (changeset.from_serial(), changeset.to_serial()),
        (Serial::new(first), Serial::new(next))
    );
}

/// D227, D224: `pods: disabled` written at a reload takes effect at once, on the version served: the pod names are
/// NXDOMAIN, the Services still answered, with no list asked again and no watch closed: the source is not started
/// again for it.
#[test]
fn d224_pods_disabled_at_a_reload_applies_without_a_relist() {
    let cluster = Cluster::start(|seen| {
        if seen.watch {
            Reply::Held
        } else {
            Reply::Whole(listed(MINOR, seen.resource))
        }
    });
    let mut server = cluster.server(0, listener().local_addr().expect("an address"));
    let health = health(&mut server);
    server.event("Kubernetes zone built").expect("built");
    let pod = ("192-0-2-1.default.pod.cluster.local.", "192.0.2.1");
    until("the pod name answered", || resolves(&server, pod));
    let lists = [
        Resource::Services,
        Resource::EndpointSlices,
        Resource::Namespaces,
    ]
    .map(|resource| cluster.lists(resource));
    assert_eq!(lists, [1, 1, 1]);

    rewrite(
        &mut server,
        "startup_timeout_ms: 0}",
        "startup_timeout_ms: 0, pods: disabled}",
    );
    until("the pod name refused", || {
        ask(&server, pod.0, RecordType::A).rcode() == Rcode::NXDOMAIN
    });
    assert!(resolves(&server, KUBERNETES), "the Services still answer");
    assert!(ready(health).starts_with("HTTP/1.1 200 "));
    let after = [
        Resource::Services,
        Resource::EndpointSlices,
        Resource::Namespaces,
    ]
    .map(|resource| cluster.lists(resource));
    assert_eq!(after, lists, "no relist");
    assert_eq!(cluster.api.closed(), 0, "no watch closed");
}

/// D227: a watch lost (the connection closed, then 500 to each request) keeps the last version served and the gate
/// open: the failure is logged and counted by the watch (D226), the zone untouched.
#[test]
fn d227_a_watch_lost_keeps_the_last_version_served() {
    let release = Arc::new(AtomicBool::new(false));
    let released = Arc::clone(&release);
    let watches = Watches::default();
    let failing = || Request {
        name: "services-watch-failing".to_owned(),
        request: "GET /api/v1/services?watch=true".to_owned(),
        status: 500,
        content_type: "application/json".to_owned(),
        note: None,
        body: b"{}".to_vec(),
    };
    let cluster = Cluster::start(move |seen| match (seen.watch, seen.resource) {
        (false, resource) => Reply::Whole(listed(MINOR, resource)),
        (true, Resource::Services) => match watches.next(Resource::Services) {
            0 => {
                waits(&released);
                Reply::Closed(Vec::new())
            }
            _ => Reply::Whole(failing()),
        },
        (true, _) => Reply::Held,
    });
    let mut server = cluster.server(0, listener().local_addr().expect("an address"));
    let health = health(&mut server);
    server.event("Kubernetes zone built").expect("built");
    until("the Service answered", || resolves(&server, KUBERNETES));
    until("the gate opened", || {
        ready(health).starts_with("HTTP/1.1 200 ")
    });

    release.store(true, Ordering::Relaxed);
    let failed = server
        .event("Kubernetes watch failed")
        .expect("the failure logged, as it is counted");
    assert_eq!(failed["fields"]["resource"], "services", "{failed}");
    thread::sleep(Duration::from_secs(2));
    assert!(resolves(&server, KUBERNETES), "the last version answers");
    assert!(ready(health).starts_with("HTTP/1.1 200 "), "the gate open");
}

/// A configuration of `dedensd` serving what `CoreDNS` served on the captured cluster (its Corefile's
/// `kubernetes cluster.local in-addr.arpa ip6.arpa`) from the kubeconfig at `kubeconfig`, with a health listener.
fn golden(listen: &str, kubeconfig: &Path) -> String {
    format!(
        "listen: ['{listen}']\nhealth: '127.0.0.1:0'\nkubernetes:\n  kubeconfig: '{}'\n  context: kind-dedens\n\
         pipeline: [zones]\nstages:\n  zones:\n    type: authoritative\n    zones:\n\
         \x20     - {{name: cluster.local, \
         kubernetes: {{ns_service: {{namespace: kube-system, name: kube-dns}}, startup_timeout_ms: 0}}}}\n\
         \x20     - {{name: in-addr.arpa, kubernetes: {{reverse_of: cluster.local}}}}\n\
         \x20     - {{name: ip6.arpa, kubernetes: {{reverse_of: cluster.local}}}}\n",
        kubeconfig.display()
    )
}

/// The answers of `server` to the questions of `captured`, by stem.
fn answered(server: &Server, captured: &BTreeMap<String, Answer>) -> BTreeMap<String, Answer> {
    (captured.iter())
        .map(|(stem, theirs)| {
            let question = &theirs.question;
            let reply = ask(server, &question.name.to_string(), question.qtype);
            (stem.clone(), Answer::of(&reply))
        })
        .collect()
}

/// The differences from `theirs` unlisted for the offline run of `ours` with `server`'s answers to the questions of
/// `after`, asked again until none is left or [`PATIENCE`] is over: the events replayed are served by a version
/// built past the debounce, which no signal names.
fn converged(
    server: &Server,
    theirs: &BTreeMap<String, Answer>,
    mut ours: BTreeMap<String, Answer>,
    after: &BTreeMap<String, Answer>,
) -> Vec<String> {
    let start = Instant::now();
    loop {
        ours.extend(answered(server, after));
        let wrong = compare(Run::Captured, theirs, &ours);
        if wrong.is_empty() || start.elapsed() >= PATIENCE {
            return wrong;
        }
        thread::sleep(Duration::from_millis(20));
    }
}

/// D229, the Kubernetes DNS specification §2 and §3: every query `CoreDNS` was asked on each captured cluster,
/// asked of `dedensd` listing the same objects once its gate opened (the version of the three lists served; the
/// "Kubernetes zone built" event comes before), is answered as `CoreDNS` answered, but for the differences `KNOWN`
/// lists; then the watches' events replayed, the queries `CoreDNS` was asked after them too, once answered so.
#[test]
fn d229_spec_s2_every_query_is_answered_as_coredns_answered() {
    let mut wrong = Vec::new();
    for minor in MINORS {
        let replay = Arc::new(AtomicBool::new(false));
        let replayed = Arc::clone(&replay);
        let watches = Watches::default();
        let cluster = Cluster::start(move |seen| match (seen.watch, seen.resource) {
            (false, resource) => Reply::Whole(listed(minor, resource)),
            (true, resource) => match watches.next(resource) {
                0 => {
                    waits(&replayed);
                    let watch = format!("{}-watch", resource.as_str());
                    Reply::Closed(Request::read(minor, &watch).body)
                }
                _ => Reply::Held,
            },
        });
        let kubeconfig = cluster.dir.path().join("kubeconfig");
        let mut server = Server::configured(|listen| golden(listen, &kubeconfig));
        let health = health(&mut server);
        until("the gate opened", || {
            ready(health).starts_with("HTTP/1.1 200 ")
        });
        let (after, before): (BTreeMap<_, _>, BTreeMap<_, _>) = (coredns(minor).into_iter())
            .map(|(stem, text)| (stem, Answer::read(&text)))
            .partition(|(stem, _)| stem.starts_with("after-"));
        let ours = answered(&server, &before);

        replay.store(true, Ordering::Relaxed);
        for resource in [
            Resource::Services,
            Resource::EndpointSlices,
            Resource::Namespaces,
        ] {
            cluster.api.watched(resource, 1);
        }
        let mut theirs = before;
        theirs.extend(after.clone());
        wrong.extend(
            converged(&server, &theirs, ours, &after)
                .into_iter()
                .map(|line| format!("{minor} {line}")),
        );
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
