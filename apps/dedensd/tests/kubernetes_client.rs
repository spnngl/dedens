//! The watches of the Kubernetes API (D226) against a loopback API server over TLS replaying the captures of a kind
//! cluster (D220, `just kind-capture-all`): lists joined page by page, watches resumed from their last
//! `resourceVersion`, `410 Gone` relisted, refused credentials retried, the configured CA alone trusted.
//!
//! In-cluster is the configuration kube-rs's `Config::incluster()` makes, its token and CA in a temporary directory
//! (kube-rs reads them from fixed paths); a kubeconfig is kind's layout, read by `dedensd`'s `Source`.

use std::collections::{HashMap, VecDeque};
use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use compio::rustls::crypto::ring;
use compio::rustls::pki_types::CertificateDer;
use compio::rustls::server::WebPkiClientVerifier;
use compio::rustls::{RootCertStore, ServerConfig, ServerConnection, StreamOwned};
use data_encoding::BASE64;
use dedens_kubernetes::{Change, Event, List, Selector};
use dedens_testkit::certificates::{Certificates, certificates};
use dedens_testkit::kubernetes::{MINORS, Request};
use dedensd::kubernetes::{CHANNEL, Relists, Resource, Source, Watched, watch};
use flume::Receiver;
use serde_json::{Value, json};

/// The minor whose captures the tests replay when one is enough: the oldest.
const MINOR: &str = MINORS[0];

/// How long an event is waited for.
const PATIENCE: Duration = Duration::from_secs(20);

/// A request the API server got.
#[derive(Debug, Clone)]
struct Seen {
    /// The path, without the query.
    path: String,
    /// The query's parameters, decoded.
    query: HashMap<String, String>,
    /// The bearer token, when there is one.
    token: Option<String>,
}

impl Seen {
    fn watch(&self) -> bool {
        self.query.get("watch").is_some_and(|watch| watch == "true")
    }

    fn resource(&self) -> Resource {
        let resource = match self.path.rsplit('/').next() {
            Some("services") => Some(Resource::Services),
            Some("endpointslices") => Some(Resource::EndpointSlices),
            Some("namespaces") => Some(Resource::Namespaces),
            _ => None,
        };
        resource.expect("a request of a resource watched")
    }
}

/// What the API server answers.
enum Reply {
    /// A response of its length; the connection stays open.
    Whole(Request),
    /// A watch's body, then the connection closed.
    Closed(Vec<u8>),
    /// A watch that sends nothing, held open.
    Held,
}

/// An API server of HTTP/1.1 over TLS on loopback, answering by `answer`; each request kept.
struct Api {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<Seen>>>,
}

impl Api {
    fn start(
        config: ServerConfig,
        answer: impl Fn(&Seen) -> Reply + Send + Sync + 'static,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a TCP port");
        let addr = listener.local_addr().expect("its address");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (config, answer, kept) = (Arc::new(config), Arc::new(answer), Arc::clone(&seen));
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { continue };
                let (config, answer, seen) =
                    (Arc::clone(&config), Arc::clone(&answer), Arc::clone(&kept));
                thread::spawn(move || {
                    let connection = ServerConnection::new(config).expect("a TLS connection");
                    serve(StreamOwned::new(connection, stream), &*answer, &seen);
                });
            }
        });
        Self { addr, seen }
    }

    /// The requests so far.
    fn seen(&self) -> Vec<Seen> {
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The `n`th watch request of `resource`, waited for.
    fn watched(&self, resource: Resource, n: usize) -> Seen {
        let start = Instant::now();
        loop {
            let watches: Vec<_> = (self.seen().into_iter())
                .filter(|seen| seen.watch() && seen.resource() == resource)
                .collect();
            if let Some(seen) = watches.into_iter().nth(n) {
                return seen;
            }
            assert!(start.elapsed() < PATIENCE, "no watch {n} of {resource:?}");
            thread::sleep(Duration::from_millis(50));
        }
    }
}

/// The watch requests of each resource, counted: the number of the next is the order it came in.
#[derive(Default)]
struct Watches(Mutex<HashMap<Resource, usize>>);

impl Watches {
    /// The number of the watch of `resource` this one is, from 0.
    fn next(&self, resource: Resource) -> usize {
        let mut counts = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let count = counts.entry(resource).or_default();
        *count += 1;
        *count - 1
    }
}

type Stream = StreamOwned<ServerConnection, TcpStream>;

/// Answers the requests of one connection until it closes or a watch ends it.
fn serve(stream: Stream, answer: &(dyn Fn(&Seen) -> Reply + Send + Sync), seen: &Mutex<Vec<Seen>>) {
    let mut reader = BufReader::new(stream);
    loop {
        let Some(request) = read(&mut reader) else {
            return;
        };
        seen.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(request.clone());
        let stream = reader.get_mut();
        match answer(&request) {
            Reply::Whole(capture) => {
                let head = format!(
                    "HTTP/1.1 {} -\r\ncontent-type: {}\r\ncontent-length: {}\r\n\r\n",
                    capture.status,
                    capture.content_type,
                    capture.body.len()
                );
                let sent = stream
                    .write_all(head.as_bytes())
                    .and_then(|()| stream.write_all(&capture.body))
                    .and_then(|()| stream.flush());
                if sent.is_err() {
                    return;
                }
            }
            Reply::Closed(body) => {
                let head = "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\nconnection: close\r\n\r\n";
                let _ = stream
                    .write_all(head.as_bytes())
                    .and_then(|()| stream.write_all(&body))
                    .and_then(|()| stream.flush());
                stream.conn.send_close_notify();
                let _ = stream.flush();
                return;
            }
            Reply::Held => {
                let head = "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\nconnection: close\r\n\r\n";
                let _ = stream
                    .write_all(head.as_bytes())
                    .and_then(|()| stream.flush());
                loop {
                    thread::park();
                }
            }
        }
    }
}

/// The next request of the connection, its body none (the watches send only GET).
fn read(reader: &mut BufReader<Stream>) -> Option<Seen> {
    let mut line = String::new();
    reader.read_line(&mut line).ok().filter(|&read| read > 0)?;
    let target = line.split(' ').nth(1)?.to_owned();
    let mut token = None;
    loop {
        line.clear();
        reader.read_line(&mut line).ok()?;
        let header = line.trim_end();
        if header.is_empty() {
            break;
        }
        if let Some((name, value)) = header.split_once(": ")
            && name.eq_ignore_ascii_case("authorization")
        {
            token = value.strip_prefix("Bearer ").map(str::to_owned);
        }
    }
    let (path, query) = target.split_once('?').unwrap_or((&target, ""));
    let query = (query.split('&'))
        .filter_map(|pair| pair.split_once('='))
        .map(|(key, value)| (key.to_owned(), decoded(value)))
        .collect();
    Some(Seen {
        path: path.to_owned(),
        query,
        token,
    })
}

/// `text` percent-decoded.
fn decoded(text: &str) -> String {
    let mut bytes = Vec::new();
    let mut rest = text.as_bytes();
    while let [first, tail @ ..] = rest {
        if let (b'%', [high, low, after @ ..]) = (first, tail) {
            let hex = std::str::from_utf8(&[*high, *low]).expect("hex").to_owned();
            bytes.push(u8::from_str_radix(&hex, 16).expect("a hex byte"));
            rest = after;
        } else {
            bytes.push(*first);
            rest = tail;
        }
    }
    String::from_utf8(bytes).expect("UTF-8")
}

/// A TLS server configuration with the server's certificate of `certificates`, asking for a client certificate
/// signed by `clients` when there is one.
fn tls(certificates: &Certificates, clients: Option<&CertificateDer<'static>>) -> ServerConfig {
    let provider = Arc::new(ring::default_provider());
    let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .expect("TLS versions");
    let builder = match clients {
        Some(ca) => {
            let mut roots = RootCertStore::empty();
            roots.add(ca.clone()).expect("a root");
            let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                .build()
                .expect("a client verifier");
            builder.with_client_cert_verifier(verifier)
        }
        None => builder.with_no_client_auth(),
    };
    builder
        .with_single_cert(
            vec![certificates.server.clone()],
            certificates.key.clone_key(),
        )
        .expect("a server configuration")
}

/// The configuration kube-rs's `Config::incluster()` makes, for the server at `addr`, its CA and token files in
/// `dir`.
fn in_cluster(addr: SocketAddr, dir: &Path, ca: &Certificates) -> kube::Config {
    let (ca_file, token_file) = (dir.join("ca.crt"), dir.join("token"));
    std::fs::write(&ca_file, &ca.ca_pem).expect("the CA written");
    let mut config = kube::Config::new(format!("https://{addr}").parse().expect("a URI"));
    config.root_cert = Some(vec![ca.ca.to_vec()]);
    config.root_cert_file = Some(ca_file);
    config.auth_info.token_file = Some(token_file.display().to_string());
    config
}

/// The capture `name` of [`MINOR`].
fn capture(name: &str) -> Request {
    Request::read(MINOR, name)
}

/// The list capture of `resource` (`services`, …), whole.
fn listed(minor: &str, resource: Resource) -> Request {
    Request::read(minor, resource.as_str())
}

/// The resource a message is of.
fn resource(watched: &Watched) -> Resource {
    match watched {
        Watched::List(List::Services(_)) | Watched::Event(Event::Service(_)) => Resource::Services,
        Watched::List(List::Slices(_)) | Watched::Event(Event::Slice(_)) => {
            Resource::EndpointSlices
        }
        Watched::List(List::Namespaces(_)) | Watched::Event(Event::Namespace(_)) => {
            Resource::Namespaces
        }
    }
}

/// The objects of a list; none for a change.
fn objects(watched: &Watched) -> Option<usize> {
    match watched {
        Watched::List(List::Services(objects)) => Some(objects.len()),
        Watched::List(List::Slices(objects)) => Some(objects.len()),
        Watched::List(List::Namespaces(objects)) => Some(objects.len()),
        Watched::Event(_) => None,
    }
}

/// What a message says of its object: `applied`, `deleted` or `refused`; none for a list.
fn update(watched: &Watched) -> Option<&'static str> {
    fn kind<T>(change: &Change<T>) -> &'static str {
        match change {
            Change::Applied(_) => "applied",
            Change::Deleted(_) => "deleted",
            Change::Refused(_) => "refused",
        }
    }
    match watched {
        Watched::List(_) => None,
        Watched::Event(Event::Service(change)) => Some(kind(change)),
        Watched::Event(Event::Slice(change)) => Some(kind(change)),
        Watched::Event(Event::Namespace(change)) => Some(kind(change)),
    }
}

/// The messages the watches hand over, kept by resource: the three watches interleave theirs.
struct Events {
    receiver: Receiver<Watched>,
    kept: HashMap<Resource, VecDeque<Watched>>,
    relists: Arc<Relists>,
}

impl Events {
    /// The next list of `of`, its objects: a list is one message, whole.
    fn list(&mut self, of: Resource) -> usize {
        let [watched] = &self.next(of, 1)[..] else {
            unreachable!("one message of one")
        };
        objects(watched).expect("a list, not a change")
    }

    /// What the next `count` messages of `of` say, which are changes.
    fn updates(&mut self, of: Resource, count: usize) -> Vec<&'static str> {
        (self.next(of, count).iter())
            .map(|watched| update(watched).expect("a change, not a list"))
            .collect()
    }

    /// The next `count` messages of `of`.
    fn next(&mut self, of: Resource, count: usize) -> Vec<Watched> {
        let mut got = Vec::new();
        while got.len() < count {
            if let Some(event) = self.kept.get_mut(&of).and_then(VecDeque::pop_front) {
                got.push(event);
                continue;
            }
            let event = (self.receiver.recv_timeout(PATIENCE))
                .map_err(|_| {
                    let kept: Vec<_> = self.kept.iter().map(|(r, e)| (r, e.len())).collect();
                    format!(
                        "{of:?}: {} events of {count}: {got:?}, kept {kept:?}",
                        got.len()
                    )
                })
                .expect("an event");
            self.kept
                .entry(resource(&event))
                .or_default()
                .push_back(event);
        }
        got
    }

    /// Whether no message of `of` comes in `wait`.
    fn nothing(&mut self, of: Resource, wait: Duration) -> bool {
        let deadline = Instant::now() + wait;
        while let Ok(watched) = self.receiver.recv_deadline(deadline) {
            self.kept
                .entry(resource(&watched))
                .or_default()
                .push_back(watched);
        }
        self.kept.get(&of).is_none_or(VecDeque::is_empty)
    }
}

/// The number of objects of a list body.
fn items(body: &[u8]) -> usize {
    let list: Value = serde_json::from_slice(body).expect("a list");
    list["items"].as_array().expect("items").len()
}

/// `watch` started on `config`, with a channel of its own.
fn started(config: kube::Config) -> Events {
    started_with(config, Selectors::default(), CHANNEL)
}

/// The label selectors of a watch: of the Services and `EndpointSlices`, of the Namespaces.
#[derive(Default)]
struct Selectors {
    labels: Selector,
    namespace_labels: Selector,
}

/// `watch` started on `config` with `selectors`, its channel of `capacity` messages.
fn started_with(config: kube::Config, selectors: Selectors, capacity: usize) -> Events {
    spawned(async move || Ok(config.clone()), selectors, capacity).1
}

/// `watch` started on what `resolve` gives with `selectors`, its channel of `capacity` messages: its thread, and
/// what it hands over.
fn spawned<R>(resolve: R, selectors: Selectors, capacity: usize) -> (thread::JoinHandle<()>, Events)
where
    R: AsyncFn() -> anyhow::Result<kube::Config> + Send + 'static,
{
    let (sender, receiver) = flume::bounded(capacity);
    let relists = Arc::new(Relists::default());
    let thread = watch(
        resolve,
        selectors.labels,
        selectors.namespace_labels,
        Arc::clone(&relists),
        sender,
    )
    .expect("the watch thread");
    let events = Events {
        receiver,
        kept: HashMap::new(),
        relists,
    };
    (thread, events)
}

/// The pages of the Services list by the `continue` token that asks for each, the first by none.
fn pages(minor: &str) -> HashMap<String, Request> {
    let mut pages = HashMap::new();
    let mut token = String::new();
    for page in 1.. {
        let name = format!("services-page-{page}");
        if !dedens_testkit::path(&format!("kubernetes/{minor}/api/{name}.json")).exists() {
            break;
        }
        let capture = Request::read(minor, &name);
        let list: Value = serde_json::from_slice(&capture.body).expect("a list");
        let next = list["metadata"]["continue"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        pages.insert(std::mem::replace(&mut token, next), capture);
    }
    pages
}

/// The first `lines` events of a watch capture, and half the next line.
fn cut(body: &[u8], lines: usize) -> Vec<u8> {
    let mut whole: Vec<&[u8]> = body.split_inclusive(|&byte| byte == b'\n').collect();
    let half = whole[lines].len() / 2;
    let partial = &whole[lines][..half];
    whole.truncate(lines);
    let mut cut = whole.concat();
    cut.extend_from_slice(partial);
    cut
}

/// The `resourceVersion` of the event on line `line` of a watch capture.
fn version(body: &[u8], line: usize) -> String {
    let lines: Vec<&[u8]> = body.split(|&byte| byte == b'\n').collect();
    let event: Value = serde_json::from_slice(lines[line]).expect("an event");
    event["object"]["metadata"]["resourceVersion"]
        .as_str()
        .expect("a version")
        .to_owned()
}

/// The `Apply` and `Delete` events a watch capture's first `lines` events make: bookmarks make none.
fn changes(body: &[u8], lines: usize) -> (usize, usize) {
    let types: Vec<String> = (body.split(|&byte| byte == b'\n'))
        .filter(|line| !line.is_empty())
        .take(lines)
        .map(|line| {
            let event: Value = serde_json::from_slice(line).expect("an event");
            event["type"].as_str().expect("a type").to_owned()
        })
        .collect();
    let deleted = types.iter().filter(|kind| *kind == "DELETED").count();
    let applied = (types.iter())
        .filter(|kind| *kind == "ADDED" || *kind == "MODIFIED")
        .count();
    (applied, deleted)
}

/// In-cluster: the CA and the token of the `ServiceAccount` (D226). Services listed in pages joined, then a watch
/// whose stream ends resumed from the version of its last event, a bookmark; `EndpointSlices` watched until a line
/// is cut, resumed from the version of the last whole one; each object handed over mapped.
#[test]
fn in_cluster_lists_pages_and_resumes_cut_watches() {
    for minor in MINORS {
        let ca = certificates();
        let dir = tempfile::tempdir().expect("a directory");
        std::fs::write(dir.path().join("token"), "token-of-the-service-account")
            .expect("the token written");
        let pages = pages(minor);
        let joined: usize = pages.values().map(|page| items(&page.body)).sum();
        let services = Request::read(minor, "services-watch").body;
        let slices = Request::read(minor, "endpointslices-watch").body;
        let (watched, slices_cut) = (services.clone(), cut(&slices, 3));
        let first = Watches::default();
        let api = Api::start(tls(&ca, None), move |seen| {
            let resource = seen.resource();
            if !seen.watch() {
                return match resource {
                    Resource::Services => {
                        let token = seen.query.get("continue").cloned().unwrap_or_default();
                        Reply::Whole(pages.get(&token).expect("a page of a token").clone())
                    }
                    _ => Reply::Whole(listed(minor, resource)),
                };
            }
            match (resource, first.next(resource)) {
                (Resource::Services, 0) => Reply::Closed(watched.clone()),
                (Resource::EndpointSlices, 0) => Reply::Closed(slices_cut.clone()),
                _ => Reply::Held,
            }
        });
        let mut events = started(in_cluster(api.addr, dir.path(), &ca));

        assert_eq!(
            joined,
            items(&listed(minor, Resource::Services).body),
            "{minor}: pages"
        );
        assert_eq!(events.list(Resource::Services), joined, "{minor}");
        let (applied, deleted) = changes(&services, usize::MAX);
        let followed = events.updates(Resource::Services, applied + deleted);
        let removals = followed.iter().filter(|kind| **kind == "deleted").count();
        assert_eq!(removals, deleted, "{minor}");
        assert_eq!(
            followed.len() - removals,
            applied,
            "{minor}: every change mapped"
        );
        let last = services
            .split(|&b| b == b'\n')
            .filter(|line| !line.is_empty())
            .count()
            - 1;
        assert_eq!(
            api.watched(Resource::Services, 1)
                .query
                .get("resourceVersion"),
            Some(&version(&services, last)),
            "{minor}: resumed from the bookmark"
        );

        let slices_listed = items(&listed(minor, Resource::EndpointSlices).body);
        assert_eq!(
            events.list(Resource::EndpointSlices),
            slices_listed,
            "{minor}"
        );
        let (applied, deleted) = changes(&slices, 3);
        events.updates(Resource::EndpointSlices, applied + deleted);
        assert_eq!(
            api.watched(Resource::EndpointSlices, 1)
                .query
                .get("resourceVersion"),
            Some(&version(&slices, 2)),
            "{minor}: resumed from the last whole line"
        );
        let namespaces = items(&listed(minor, Resource::Namespaces).body);
        assert_eq!(events.list(Resource::Namespaces), namespaces, "{minor}");
        let tokens: Vec<_> = api.seen().into_iter().map(|seen| seen.token).collect();
        assert!(
            (tokens.iter()).all(|token| token.as_deref() == Some("token-of-the-service-account")),
            "{minor}: {tokens:?}"
        );
    }
}

/// A kubeconfig of kind's layout, its CA, client certificate and key inline, a bearer token too, for the server at
/// `addr`; its current context another cluster's, on a port nothing listens on.
fn kubeconfig(addr: SocketAddr, ca: &Certificates, client: &Certificates) -> String {
    let data = |pem: &str| BASE64.encode(pem.as_bytes());
    let mut yaml =
        String::from("apiVersion: v1\nkind: Config\npreferences: {}\ncurrent-context: elsewhere\n");
    let _ = write!(
        yaml,
        "clusters:\n\
         - name: kind-dedens\n  cluster:\n    certificate-authority-data: {}\n    server: https://{addr}\n\
         - name: elsewhere\n  cluster:\n    certificate-authority-data: {}\n    server: https://127.0.0.1:1\n\
         contexts:\n\
         - name: kind-dedens\n  context:\n    cluster: kind-dedens\n    user: kind-dedens\n\
         - name: elsewhere\n  context:\n    cluster: elsewhere\n    user: kind-dedens\n\
         users:\n\
         - name: kind-dedens\n  user:\n    client-certificate-data: {}\n    client-key-data: {}\n    token: token-of-the-user\n",
        data(&ca.ca_pem),
        data(&ca.ca_pem),
        data(&client.server_pem),
        data(&client.key_pem),
    );
    yaml
}

/// A kubeconfig, read by `Source` with a context of its own (D226): the client certificate presented, the token
/// sent, the cluster of the context named.
#[test]
fn a_kubeconfig_presents_its_client_certificate_and_token() {
    let (ca, client) = (certificates(), certificates());
    let api = Api::start(tls(&ca, Some(&client.ca)), |seen| {
        if seen.watch() {
            Reply::Held
        } else {
            Reply::Whole(listed(MINOR, seen.resource()))
        }
    });
    let dir = tempfile::tempdir().expect("a directory");
    let path = dir.path().join("kubeconfig");
    std::fs::write(&path, kubeconfig(api.addr, &ca, &client)).expect("the kubeconfig written");
    let source = Source {
        kubeconfig: Some(path),
        context: Some("kind-dedens".to_owned()),
    };
    let (_, mut events) = spawned(
        async move || source.resolve().await,
        Selectors::default(),
        CHANNEL,
    );

    for resource in [
        Resource::Services,
        Resource::EndpointSlices,
        Resource::Namespaces,
    ] {
        assert_eq!(
            events.list(resource),
            items(&listed(MINOR, resource).body),
            "{resource:?}"
        );
    }
    let tokens: Vec<_> = api.seen().into_iter().map(|seen| seen.token).collect();
    assert!(
        (tokens.iter()).all(|token| token.as_deref() == Some("token-of-the-user")),
        "{tokens:?}"
    );
}

/// A kubeconfig written without a context (D226): its own current context, never `Config::infer()`'s.
#[test]
fn a_kubeconfig_alone_is_read_at_its_current_context() {
    let (ca, client) = (certificates(), certificates());
    let dir = tempfile::tempdir().expect("a directory");
    let path = dir.path().join("kubeconfig");
    let addr = SocketAddr::from(([127, 0, 0, 1], 2));
    std::fs::write(&path, kubeconfig(addr, &ca, &client)).expect("the kubeconfig written");
    let source = Source {
        kubeconfig: Some(path),
        context: None,
    };
    let runtime = (tokio::runtime::Builder::new_current_thread().enable_all())
        .build()
        .expect("a runtime");
    let config = runtime
        .block_on(source.resolve())
        .expect("the kubeconfig read");
    assert_eq!(config.cluster_url.to_string(), "https://127.0.0.1:1/");
    // Above the 290 s a watch asks the server for, so a quiet watch is not cut by the client first (D226).
    assert_eq!(config.read_timeout, Some(Duration::from_secs(300)));
}

/// A version the server no longer has (D226): `EndpointSlices` relisted after the `ERROR` event of a `410 Gone` in
/// the watch, Services after the second page of their list answered `410 Gone`, its `continue` token expired; each
/// list handed over whole, the failed one not at all. Every list of `EndpointSlices`, the relist after the `ERROR`
/// event too, asks for the most recent version (no `resourceVersion`: kube-rs's default, not the cache's `0`).
#[test]
fn gone_relists() {
    let ca = certificates();
    let dir = tempfile::tempdir().expect("a directory");
    std::fs::write(dir.path().join("token"), "token").expect("the token written");
    let (pages, watches, expired) = (pages(MINOR), Watches::default(), AtomicBool::new(false));
    let api = Api::start(tls(&ca, None), move |seen| {
        let resource = seen.resource();
        match (resource, seen.watch()) {
            (Resource::Services, false) => match seen.query.get("continue") {
                Some(_) if !expired.swap(true, Ordering::Relaxed) => {
                    Reply::Whole(capture("endpointslices-continue-expired"))
                }
                token => Reply::Whole(pages[token.map_or("", String::as_str)].clone()),
            },
            (_, false) => Reply::Whole(listed(MINOR, resource)),
            (Resource::EndpointSlices, true) if watches.next(resource) == 0 => {
                Reply::Closed(capture("endpointslices-watch-expired").body)
            }
            (_, true) => Reply::Held,
        }
    });
    let mut events = started(in_cluster(api.addr, dir.path(), &ca));

    let sliced = items(&listed(MINOR, Resource::EndpointSlices).body);
    for _ in 0..2 {
        assert_eq!(events.list(Resource::EndpointSlices), sliced);
    }
    assert_eq!(versions(&api, Resource::EndpointSlices), [None, None]);
    let joined = items(&listed(MINOR, Resource::Services).body);
    assert_eq!(events.list(Resource::Services), joined);
    assert!(events.nothing(Resource::Services, Duration::from_secs(1)));
    assert_eq!(capture("endpointslices-continue-expired").status, 410);
}

/// The `resourceVersion` each list of `resource` asked for, in order.
fn versions(api: &Api, resource: Resource) -> Vec<Option<String>> {
    (api.seen().into_iter())
        .filter(|seen| !seen.watch() && seen.resource() == resource)
        .map(|seen| seen.query.get("resourceVersion").cloned())
        .collect()
}

/// A watch answered `410 Gone` when it starts is relisted, not retried from the version the list gave, kube-rs
/// retrying it for ever; both lists ask for the most recent
/// version (no `resourceVersion`: kube-rs's default, not the cache's `0`).
#[test]
fn a_watch_gone_at_its_start_relists() {
    let ca = certificates();
    let dir = tempfile::tempdir().expect("a directory");
    std::fs::write(dir.path().join("token"), "token").expect("the token written");
    let watches = Watches::default();
    let api = Api::start(tls(&ca, None), move |seen| {
        let resource = seen.resource();
        match (seen.watch(), resource) {
            (false, _) => Reply::Whole(listed(MINOR, resource)),
            (true, Resource::Services) if watches.next(resource) == 0 => {
                Reply::Whole(capture("endpointslices-continue-expired"))
            }
            (true, _) => Reply::Held,
        }
    });
    let mut events = started(in_cluster(api.addr, dir.path(), &ca));

    let services = items(&listed(MINOR, Resource::Services).body);
    for _ in 0..2 {
        assert_eq!(events.list(Resource::Services), services);
    }
    assert_eq!(versions(&api, Resource::Services), [None, None]);
}

/// A relist asked by the zone source (D225, D227) lists that resource again, whole, from the most recent version, the
/// others left to their watches.
#[test]
fn an_asked_relist_lists_its_resource_alone_again() {
    let ca = certificates();
    let (dir, api) = (token_dir(), quiet(&ca));
    let mut events = started(in_cluster(api.addr, dir.path(), &ca));
    for resource in RESOURCES {
        events.list(resource);
        api.watched(resource, 0);
    }

    events.relists.ask(Resource::EndpointSlices);
    let slices = items(&listed(MINOR, Resource::EndpointSlices).body);
    assert_eq!(events.list(Resource::EndpointSlices), slices);
    assert_eq!(versions(&api, Resource::EndpointSlices), [None, None]);
    for resource in [Resource::Services, Resource::Namespaces] {
        assert!(events.nothing(resource, Duration::from_secs(1)));
        assert_eq!(versions(&api, resource), [None]);
    }
}

/// The `ServiceAccount`'s token file replaced: a later request carries the new token, as kubelet rotates it
/// (kube-rs re-reads the file within a minute). Refused meanwhile, `401` for Services and `403` for Namespaces, the
/// watches back off, a handful of requests each, not one at a time.
#[test]
fn rotated_tokens_are_read_and_refusals_back_off() {
    let ca = certificates();
    let dir = tempfile::tempdir().expect("a directory");
    let token = dir.path().join("token");
    std::fs::write(&token, "old").expect("the token written");
    let api = Api::start(tls(&ca, None), move |seen| {
        let resource = seen.resource();
        match resource {
            Resource::Services => Reply::Whole(capture("services-unauthorized")),
            Resource::Namespaces => Reply::Whole(capture("services-forbidden")),
            Resource::EndpointSlices if seen.watch() => {
                thread::sleep(Duration::from_millis(500));
                Reply::Closed(Vec::new())
            }
            Resource::EndpointSlices => Reply::Whole(listed(MINOR, resource)),
        }
    });
    let mut events = started(in_cluster(api.addr, dir.path(), &ca));
    assert_eq!(
        events.list(Resource::EndpointSlices),
        items(&listed(MINOR, Resource::EndpointSlices).body)
    );
    std::fs::write(&token, "new").expect("the token replaced");

    let start = Instant::now();
    let rotated = loop {
        let seen = api.seen();
        if let Some(at) = seen
            .iter()
            .position(|seen| seen.token.as_deref() == Some("new"))
        {
            break seen[..at].to_vec();
        }
        assert!(
            start.elapsed() < Duration::from_secs(90),
            "the token never re-read"
        );
        thread::sleep(Duration::from_millis(200));
    };
    assert!(
        rotated
            .iter()
            .all(|seen| seen.token.as_deref() == Some("old"))
    );
    for refused in [Resource::Services, Resource::Namespaces] {
        let count = rotated
            .iter()
            .filter(|seen| seen.resource() == refused)
            .count();
        assert!(
            (2..=12).contains(&count),
            "{refused:?}: {count} requests in {:?}",
            start.elapsed()
        );
    }
    assert!(events.nothing(Resource::Services, Duration::ZERO));
    assert!(events.nothing(Resource::Namespaces, Duration::ZERO));
}

/// The CA of the configuration alone is trusted: a server whose certificate another CA signed gets no request, and
/// no event is handed over.
#[test]
fn another_ca_is_refused() {
    let (ca, other) = (certificates(), certificates());
    let dir = tempfile::tempdir().expect("a directory");
    std::fs::write(dir.path().join("token"), "token").expect("the token written");
    let api = Api::start(tls(&other, None), |seen| {
        Reply::Whole(listed(MINOR, seen.resource()))
    });
    let mut events = started(in_cluster(api.addr, dir.path(), &ca));

    for resource in [
        Resource::Services,
        Resource::EndpointSlices,
        Resource::Namespaces,
    ] {
        assert!(
            events.nothing(resource, Duration::from_secs(3)),
            "{resource:?}"
        );
    }
    assert!(api.seen().is_empty());
}

/// The three resources.
const RESOURCES: [Resource; 3] = [
    Resource::Services,
    Resource::EndpointSlices,
    Resource::Namespaces,
];

/// An API server that answers every list with its capture and holds every watch.
fn quiet(ca: &Certificates) -> Api {
    Api::start(tls(ca, None), |seen| {
        if seen.watch() {
            Reply::Held
        } else {
            Reply::Whole(listed(MINOR, seen.resource()))
        }
    })
}

/// A directory with the token of a `ServiceAccount`.
fn token_dir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("a directory");
    std::fs::write(dir.path().join("token"), "token").expect("the token written");
    dir
}

/// The selectors reach the API as `labelSelector`, in the lists and in the watches: 06's filter on Services and
/// `EndpointSlices`, the namespaces' own on Namespaces.
#[test]
fn selectors_reach_every_request() {
    let ca = certificates();
    let (dir, api) = (token_dir(), quiet(&ca));
    let selectors = Selectors {
        labels: Selector::new([("app", "web")]).unwrap(),
        namespace_labels: Selector::new([("team", "a")]).unwrap(),
    };
    let mut events = started_with(in_cluster(api.addr, dir.path(), &ca), selectors, CHANNEL);

    for resource in RESOURCES {
        events.list(resource);
        api.watched(resource, 0);
    }
    let requests = api.seen();
    assert!(requests.len() >= 6, "{requests:?}");
    for seen in requests {
        let want = match seen.resource() {
            Resource::Namespaces => "team=a",
            _ => "app=web",
        };
        assert_eq!(
            seen.query.get("labelSelector").map(String::as_str),
            Some(want),
            "{seen:?}"
        );
    }
}

/// A channel of one message and a reader slower than the watches lose nothing: each watch waits for room, the list
/// first, then every change, in order.
#[test]
fn a_full_channel_loses_nothing() {
    let ca = certificates();
    let dir = token_dir();
    let services = capture("services-watch").body;
    let (watched, first) = (services.clone(), Watches::default());
    let api = Api::start(tls(&ca, None), move |seen| {
        let resource = seen.resource();
        match (seen.watch(), resource) {
            (false, _) => Reply::Whole(listed(MINOR, resource)),
            (true, Resource::Services) if first.next(resource) == 0 => {
                Reply::Closed(watched.clone())
            }
            (true, _) => Reply::Held,
        }
    });
    let mut events = started_with(
        in_cluster(api.addr, dir.path(), &ca),
        Selectors::default(),
        1,
    );
    // The watches fill the channel and wait for the reader.
    thread::sleep(Duration::from_millis(500));

    let (applied, deleted) = changes(&services, usize::MAX);
    assert_eq!(
        events.list(Resource::Services),
        items(&listed(MINOR, Resource::Services).body)
    );
    let mut followed = Vec::new();
    for _ in 0..applied + deleted {
        thread::sleep(Duration::from_millis(20));
        followed.extend(events.updates(Resource::Services, 1));
    }
    let removals = followed.iter().filter(|kind| **kind == "deleted").count();
    assert_eq!((followed.len() - removals, removals), (applied, deleted));
    for resource in [Resource::EndpointSlices, Resource::Namespaces] {
        assert_eq!(
            events.list(resource),
            items(&listed(MINOR, resource).body),
            "{resource:?}"
        );
    }
    assert!(events.nothing(Resource::Services, Duration::from_secs(1)));
    assert!(events.nothing(Resource::EndpointSlices, Duration::ZERO));
    assert!(events.nothing(Resource::Namespaces, Duration::ZERO));
}

/// An object the mapping refuses (a name that is not a label): absent from the list it is in, a `Refused` change
/// after it, and the watch goes on to the next.
#[test]
fn a_refused_object_is_absent_from_a_list_and_a_refused_change_after() {
    let ca = certificates();
    let dir = token_dir();
    let mut list: Value =
        serde_json::from_slice(&listed(MINOR, Resource::Namespaces).body).expect("a list");
    let objects = list["items"].as_array().expect("items").len();
    let event = |kind: &str, name: &str| {
        let mut object = list["items"][1].clone();
        object["metadata"]["name"] = json!(name);
        json!({"type": kind, "object": object}).to_string()
    };
    let body = format!(
        "{}\n{}\n",
        event("ADDED", "Bad_Name"),
        event("ADDED", "fine")
    );
    list["items"][0]["metadata"]["name"] = json!("Bad_Name");
    let refused = Request {
        body: serde_json::to_vec(&list).expect("a body"),
        ..listed(MINOR, Resource::Namespaces)
    };
    let watches = Watches::default();
    let api = Api::start(tls(&ca, None), move |seen| {
        let resource = seen.resource();
        match (seen.watch(), resource) {
            (false, Resource::Namespaces) => Reply::Whole(refused.clone()),
            (false, _) => Reply::Whole(listed(MINOR, resource)),
            (true, Resource::Namespaces) if watches.next(resource) == 0 => {
                Reply::Closed(body.clone().into_bytes())
            }
            (true, _) => Reply::Held,
        }
    });
    let mut events = started(in_cluster(api.addr, dir.path(), &ca));

    assert_eq!(events.list(Resource::Namespaces), objects - 1);
    assert_eq!(
        events.updates(Resource::Namespaces, 2),
        ["refused", "applied"]
    );
}

/// Waits for the thread of a `watch` to end, its channel without a reader, within 10 s: a backoff, not the 290 s of
/// a watch.
fn ends(thread: thread::JoinHandle<()>) {
    let start = Instant::now();
    while !thread.is_finished() {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "the thread is still there"
        );
        thread::sleep(Duration::from_millis(50));
    }
    thread.join().expect("no panic");
}

/// The API answers 401 to everything, every list failing and backing off: the thread ends when its reader is gone
/// at the end of the first wait, not never.
#[test]
fn a_thread_failing_to_list_ends_when_its_reader_is_gone() {
    let ca = certificates();
    let dir = token_dir();
    let api = Api::start(tls(&ca, None), |_| {
        Reply::Whole(capture("services-unauthorized"))
    });
    let config = in_cluster(api.addr, dir.path(), &ca);
    let (thread, events) = spawned(
        async move || Ok(config.clone()),
        Selectors::default(),
        CHANNEL,
    );
    let start = Instant::now();
    while api.seen().is_empty() {
        assert!(start.elapsed() < PATIENCE, "no request");
        thread::sleep(Duration::from_millis(20));
    }
    drop(events);

    ends(thread);
}

/// No client can be made: the thread ends when its reader is gone, at the end of the first wait.
#[test]
fn a_thread_with_no_client_ends_when_its_reader_is_gone() {
    let (thread, events) = spawned(
        async || Err(anyhow::anyhow!("no cluster")),
        Selectors::default(),
        CHANNEL,
    );
    drop(events);

    ends(thread);
}

/// Every list done and every watch quiet, the API server holding them open for 290 s: the thread ends once its
/// reader is gone, within a few seconds, not at the end of the watches.
#[test]
fn a_quiet_watch_ends_when_its_reader_is_gone() {
    let ca = certificates();
    let (dir, api) = (token_dir(), quiet(&ca));
    let config = in_cluster(api.addr, dir.path(), &ca);
    let (thread, mut events) = spawned(
        async move || Ok(config.clone()),
        Selectors::default(),
        CHANNEL,
    );
    for resource in RESOURCES {
        events.list(resource);
        api.watched(resource, 0);
    }
    drop(events);

    ends(thread);
}

/// A configuration of `dedensd` that watches the cluster of the kubeconfig `kubeconfig`.
fn configured(kubeconfig: &Path) -> String {
    format!(
        "listen: ['127.0.0.1:0']\nroots: off\npipeline: [up]\nstages:\n  up:\n    type: forward\n    servers: ['127.0.0.1:9']\n    timeout_ms: 5000\n    tries: 1\n    dnssec: validate\nkubernetes:\n  kubeconfig: '{}'\n",
        kubeconfig.display()
    )
}

/// `dedensd validate` makes the client the start makes: a kubeconfig that is not there fails it, one that reads
/// passes.
#[test]
fn validate_checks_the_kubernetes_source() {
    let dir = tempfile::tempdir().expect("a directory");
    let missing = dir.path().join("missing");
    let (code, stderr) = crate::util::validate(&configured(&missing));
    assert_eq!(code, Some(1), "{stderr}");
    assert!(stderr.contains("kubernetes"), "{stderr}");

    let (ca, client) = (certificates(), certificates());
    let path = dir.path().join("kubeconfig");
    let addr = SocketAddr::from(([127, 0, 0, 1], 2));
    std::fs::write(&path, kubeconfig(addr, &ca, &client)).expect("the kubeconfig written");
    let (code, stderr) = crate::util::validate(&configured(&path));
    assert_eq!(code, Some(0), "{stderr}");
}

/// The resident set of this process, in KiB.
fn rss() -> u64 {
    let out = Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .expect("ps");
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse()
        .expect("a size")
}

/// `kubectl` run with `args` and `stdin`, against the cluster of `KUBECONFIG`.
fn kubectl(args: &[&str], stdin: &str) {
    let mut child = Command::new("kubectl")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .expect("kubectl");
    (child.stdin.take().expect("its input"))
        .write_all(stdin.as_bytes())
        .expect("written");
    assert!(
        child.wait().expect("kubectl ran").success(),
        "kubectl {args:?}"
    );
}

/// The Services the loaded measure adds, `LOAD` of them, each with its selector (and so its `EndpointSlice`).
const LOAD: usize = 1000;

/// Against the kind cluster of `just kind-up`, its kubeconfig in `KUBECONFIG` (recipe in `dedensd::kubernetes`):
/// each resource listed, a Service created and deleted watched, then `LOAD` Services more; the resident set printed
/// before the watches, idle after the lists, loaded, and once a second thread has listed them all
/// (`docs/benchmarks.md`).
#[test]
#[ignore = "needs the kind cluster of `just kind-up`"]
fn kind() {
    let before = rss();
    let source = Source::default();
    let (_, mut events) = spawned(
        async move || source.resolve().await,
        Selectors::default(),
        CHANNEL,
    );
    for resource in [
        Resource::Services,
        Resource::EndpointSlices,
        Resource::Namespaces,
    ] {
        println!("{resource:?}: {} objects listed", events.list(resource));
    }
    let idle = rss();

    let named = |watched: &Watched, name: &str| {
        matches!(watched, Watched::Event(Event::Service(
            Change::Applied(service) | Change::Deleted(service)))
            if service.name().as_str() == name)
    };
    kubectl(
        &["create", "service", "clusterip", "watched", "--tcp=80"],
        "",
    );
    while !events
        .next(Resource::Services, 1)
        .iter()
        .any(|event| named(event, "watched"))
    {}
    kubectl(&["delete", "service", "watched"], "");
    loop {
        let event = events.next(Resource::Services, 1).remove(0);
        if named(&event, "watched")
            && matches!(event, Watched::Event(Event::Service(Change::Deleted(_))))
        {
            break;
        }
    }

    load(&mut events);
    let loaded = rss();
    drop(events);

    // A second thread lists them, and their slices, as a start or a relist does.
    let start = Instant::now();
    let objects = list_all();
    let listed = rss();
    println!("{objects} objects listed in {:?}", start.elapsed());
    println!(
        "resident set (KiB): before {before}, idle {idle}, loaded {loaded}, listed again {listed}"
    );
    kubectl(&["delete", "namespace", "dedens-load", "--wait=false"], "");
}

/// `LOAD` Services applied in the namespace `dedens-load`, each with its selector, waited for as `events` hand them
/// and their `EndpointSlices` over.
fn load(events: &mut Events) {
    let mut load = String::from("apiVersion: v1\nkind: List\nitems:\n");
    load.push_str("- {apiVersion: v1, kind: Namespace, metadata: {name: dedens-load}}\n");
    for n in 0..LOAD {
        let _ = writeln!(
            load,
            "- {{apiVersion: v1, kind: Service, metadata: {{name: s{n}, namespace: dedens-load}}, \
             spec: {{selector: {{app: s{n}}}, ports: [{{port: 80}}]}}}}"
        );
    }
    let start = Instant::now();
    kubectl(&["apply", "-f", "-"], &load);
    let mut services = 0;
    while services < LOAD {
        let event = events.next(Resource::Services, 1).remove(0);
        if let Watched::Event(Event::Service(Change::Applied(service))) = event
            && service.namespace().as_str() == "dedens-load"
        {
            services += 1;
        }
    }
    println!("{LOAD} Services watched in {:?}", start.elapsed());
    let mut slices = 0;
    while slices < LOAD {
        let event = events.next(Resource::EndpointSlices, 1).remove(0);
        if let Watched::Event(Event::Slice(Change::Applied(slice))) = event
            && slice.namespace().as_str() == "dedens-load"
        {
            slices += 1;
        }
    }
    println!("{LOAD} EndpointSlices watched in {:?}", start.elapsed());
}

/// The objects a new watch thread lists, every resource's list done.
fn list_all() -> usize {
    let source = Source::default();
    let (_, events) = spawned(
        async move || source.resolve().await,
        Selectors::default(),
        CHANNEL,
    );
    (0..3)
        .filter_map(|_| objects(&events.receiver.recv_timeout(PATIENCE).expect("a message")))
        .sum()
}
