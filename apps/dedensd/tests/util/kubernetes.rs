//! An API server of Kubernetes on loopback, over TLS, replaying the captures of a kind cluster (D220): what the
//! watches (D226) and the zone source (D227) are tested against.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Read as _, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use compio::rustls::crypto::ring;
use compio::rustls::pki_types::CertificateDer;
use compio::rustls::server::WebPkiClientVerifier;
use compio::rustls::{RootCertStore, ServerConfig, ServerConnection, StreamOwned};
use data_encoding::BASE64;
use dedens_testkit::certificates::Certificates;
use dedens_testkit::kubernetes::{MINORS, Request};
use dedensd::kubernetes::Resource;

/// The minor whose captures the tests replay when one is enough: the oldest.
pub(crate) const MINOR: &str = MINORS[0];

/// How long an event is waited for.
pub(crate) const PATIENCE: Duration = Duration::from_secs(20);

/// A request the API server got.
#[derive(Debug, Clone)]
pub(crate) struct Seen {
    /// The path, without the query.
    pub(crate) path: String,
    /// The query's parameters, decoded.
    pub(crate) query: HashMap<String, String>,
    /// The bearer token, when there is one.
    pub(crate) token: Option<String>,
}

impl Seen {
    pub(crate) fn watch(&self) -> bool {
        self.query.get("watch").is_some_and(|watch| watch == "true")
    }

    pub(crate) fn resource(&self) -> Resource {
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
pub(crate) enum Reply {
    /// A response of its length; the connection stays open.
    Whole(Request),
    /// A watch's body, then the connection closed.
    Closed(Vec<u8>),
    /// A watch that sends nothing, held open until the client closes it ([`Api::closed`]).
    Held,
}

/// An API server of HTTP/1.1 over TLS on loopback, answering by `answer`; each request kept.
pub(crate) struct Api {
    pub(crate) addr: SocketAddr,
    seen: Arc<Mutex<Vec<Seen>>>,
    closed: Arc<AtomicUsize>,
}

impl Api {
    pub(crate) fn start(
        config: ServerConfig,
        answer: impl Fn(&Seen) -> Reply + Send + Sync + 'static,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a TCP port");
        let addr = listener.local_addr().expect("its address");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let closed = Arc::new(AtomicUsize::new(0));
        let (config, answer, kept) = (Arc::new(config), Arc::new(answer), Arc::clone(&seen));
        let counted = Arc::clone(&closed);
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { continue };
                let (config, answer, seen, closed) = (
                    Arc::clone(&config),
                    Arc::clone(&answer),
                    Arc::clone(&kept),
                    Arc::clone(&counted),
                );
                thread::spawn(move || {
                    let connection = ServerConnection::new(config).expect("a TLS connection");
                    serve(
                        StreamOwned::new(connection, stream),
                        &*answer,
                        (&seen, &closed),
                    );
                });
            }
        });
        Self { addr, seen, closed }
    }

    /// The watches held open ([`Reply::Held`]) that the client has closed so far.
    pub(crate) fn closed(&self) -> usize {
        self.closed.load(Ordering::Relaxed)
    }

    /// The requests so far.
    pub(crate) fn seen(&self) -> Vec<Seen> {
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The `n`th watch request of `resource`, waited for.
    pub(crate) fn watched(&self, resource: Resource, n: usize) -> Seen {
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
pub(crate) struct Watches(Mutex<HashMap<Resource, usize>>);

impl Watches {
    /// The number of the watch of `resource` this one is, from 0.
    pub(crate) fn next(&self, resource: Resource) -> usize {
        let mut counts = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let count = counts.entry(resource).or_default();
        *count += 1;
        *count - 1
    }
}

type Stream = StreamOwned<ServerConnection, TcpStream>;

/// Answers the requests of one connection until it closes or a watch ends it.
fn serve(
    stream: Stream,
    answer: &(dyn Fn(&Seen) -> Reply + Send + Sync),
    (seen, closed): (&Mutex<Vec<Seen>>, &AtomicUsize),
) {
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
                // Until the client closes the connection: its watch is dropped.
                let mut sink = [0; 64];
                while reader.read(&mut sink).is_ok_and(|read| read > 0) {}
                closed.fetch_add(1, Ordering::Relaxed);
                return;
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
pub(crate) fn tls(
    certificates: &Certificates,
    clients: Option<&CertificateDer<'static>>,
) -> ServerConfig {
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

/// A kubeconfig of kind's layout, its CA, client certificate and key inline, a bearer token too, for the server at
/// `addr`; its current context another cluster's, on a port nothing listens on.
pub(crate) fn kubeconfig(addr: SocketAddr, ca: &Certificates, client: &Certificates) -> String {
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

/// The capture `name` of [`MINOR`].
pub(crate) fn capture(name: &str) -> Request {
    Request::read(MINOR, name)
}

/// The list capture of `resource` (`services`, …), whole.
pub(crate) fn listed(minor: &str, resource: Resource) -> Request {
    Request::read(minor, resource.as_str())
}
