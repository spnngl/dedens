//! The health listener (D222): kubelet's HTTP probes, `GET` or `HEAD` of `/livez` and `/readyz` over HTTP/1.1, on
//! the `dedensd-health` thread with blocking `std::net`. `/livez` is 200 while the thread runs; `/readyz` is 200 once
//! every gate of [`Readiness`] is open, 503 naming those closed. One connection at a time, closed after its answer.
//!
//! [`read`] is the request head, sans-IO (RFC 9112 §2.2, §3): the request line alone, its header fields skipped,
//! origin-form targets only (§3.2.1), a query ignored. A status answers what it refuses (RFC 9110 §15): 400 for what
//! is not HTTP/1.x, 404 for another path, 405 for another method (`Allow: GET, HEAD`, §10.2.1), 408 for a head
//! slower than [`REQUEST_TIME`], 414 for a request line longer than [`HEAD_MAX`] (RFC 9112 §3), 400 for a longer
//! head, 505 for another major version (§15.6.6).

use std::io::{self, Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::Context as _;
use socket2::{Domain, Socket, Type};

use crate::serve::ERROR_PAUSE;

/// The longest request head read, its request line included: kubelet's is 108 bytes and curl's 84
/// (`testdata/health`). Go's `http.Server`, which `CoreDNS` answers its probes with, reads 1 MiB
/// (`DefaultMaxHeaderBytes`); a probe needs none of it.
pub(crate) const HEAD_MAX: usize = 1024;

/// How long a request head may take to come, whole: kubelet's probe gives up after `timeoutSeconds`, 1 s by default
/// (`k8s.io/api/core/v1` `Probe`), so a head slower than that has no reader for its answer. `CoreDNS` waits 5 s
/// (`ReadTimeout` of `plugin/health` and `plugin/ready`). Connections are answered one at a time: a slow client holds
/// the others back this long at most.
pub(crate) const REQUEST_TIME: Duration = Duration::from_secs(1);

/// The connections the kernel queues while one is answered: kubelet probes a container every `periodSeconds`, 10 s
/// by default, a liveness, a readiness and a startup probe each; the 128 of `std::net` would only queue clients
/// waiting longer than their probe's timeout.
const BACKLOG: i32 = 16;

/// The metric of the probes answered.
const REQUESTS: &str = "dedensd_health_requests_total";

/// Describes the metric of the probes answered.
pub(crate) fn describe() {
    metrics::describe_counter!(
        REQUESTS,
        "Health probes answered, by path (/livez, /readyz, other) and status (D222)."
    );
}

/// What makes `dedensd` ready: named gates, each opened once by what it waits for, never closed again. `/readyz` is
/// 200 when all are open.
#[derive(Clone, Debug, Default)]
pub(crate) struct Readiness(Arc<Mutex<Vec<(&'static str, bool)>>>);

/// A gate of [`Readiness`], closed until [`Gate::open`]: dropped unopened, it keeps the server unready.
#[derive(Debug)]
pub(crate) struct Gate {
    readiness: Readiness,
    index: usize,
}

impl Readiness {
    /// A new gate named `name`, closed.
    pub(crate) fn gate(&self, name: &'static str) -> Gate {
        let mut gates = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        gates.push((name, false));
        Gate {
            readiness: self.clone(),
            index: gates.len() - 1,
        }
    }

    /// The names of the gates still closed, in the order they were made.
    fn closed(&self) -> Vec<&'static str> {
        let gates = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        (gates.iter())
            .filter(|(_, open)| !open)
            .map(|(name, _)| *name)
            .collect()
    }
}

impl Gate {
    /// Opens the gate, for good.
    pub(crate) fn open(self) {
        let mut gates = (self.readiness.0.lock()).unwrap_or_else(PoisonError::into_inner);
        if let Some((_, open)) = gates.get_mut(self.index) {
            *open = true;
        }
    }
}

/// What a probe asks of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Probe {
    /// `/livez`: the thread runs.
    Live,
    /// `/readyz`: every gate is open.
    Ready,
}

/// `GET`, answered with a body, or `HEAD`, without (RFC 9110 §9.3.1, §9.3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Method {
    Get,
    Head,
}

/// A probe a head asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Request {
    pub(crate) probe: Probe,
    pub(crate) method: Method,
}

/// Why a head is refused, each its status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// 400: not an HTTP/1.x request line (RFC 9112 §2.2), or a head longer than [`HEAD_MAX`].
    BadRequest,
    /// 404: another path.
    NotFound,
    /// 405: a method other than `GET` and `HEAD` on a probe's path.
    MethodNotAllowed(Probe),
    /// 408: no whole head within [`REQUEST_TIME`].
    Timeout,
    /// 414: a request line longer than [`HEAD_MAX`] (RFC 9112 §3).
    UriTooLong,
    /// 505: an HTTP version whose major is not 1.
    VersionNotSupported,
}

/// Reads the request head at the start of `bytes`: `None` while it has no end (its empty line) and is shorter than
/// [`HEAD_MAX`]. A line ends with LF, a CR before it ignored, and empty lines before the request line are skipped
/// (RFC 9112 §2.2).
pub(crate) fn read(bytes: &[u8]) -> Option<Result<Request, Refusal>> {
    let mut first = None;
    for line in bytes.split_inclusive(|&byte| byte == b'\n') {
        let Some(line) = line.strip_suffix(b"\n") else {
            break;
        };
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        match (first, line.is_empty()) {
            (None, true) | (Some(_), false) => {}
            (None, false) => first = Some(line),
            (Some(first), true) => return Some(request(first)),
        }
    }
    (bytes.len() >= HEAD_MAX).then_some(Err(if first.is_some() {
        Refusal::BadRequest
    } else {
        Refusal::UriTooLong
    }))
}

/// The request line `line`: `method SP request-target SP HTTP-version` (RFC 9112 §3).
fn request(line: &[u8]) -> Result<Request, Refusal> {
    let mut parts = line.split(|&byte| byte == b' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(Refusal::BadRequest);
    };
    // A token (RFC 9110 §5.6.2), a target of visible ASCII starting with `/`, `HTTP/` DIGIT `.` DIGIT.
    let token = !method.is_empty() && method.iter().all(|&byte| is_tchar(byte));
    let target_ok = target.first() == Some(&b'/') && target.iter().all(u8::is_ascii_graphic);
    let major = match version {
        [b'H', b'T', b'T', b'P', b'/', major, b'.', minor]
            if major.is_ascii_digit() && minor.is_ascii_digit() =>
        {
            *major
        }
        _ => return Err(Refusal::BadRequest),
    };
    if !token || !target_ok {
        return Err(Refusal::BadRequest);
    }
    if major != b'1' {
        return Err(Refusal::VersionNotSupported);
    }
    let path = target.split(|&byte| byte == b'?').next().unwrap_or(target);
    let probe = match path {
        b"/livez" => Probe::Live,
        b"/readyz" => Probe::Ready,
        _ => return Err(Refusal::NotFound),
    };
    let method = match method {
        b"GET" => Method::Get,
        b"HEAD" => Method::Head,
        _ => return Err(Refusal::MethodNotAllowed(probe)),
    };
    Ok(Request { probe, method })
}

/// A `tchar` of RFC 9110 §5.6.2.
const fn is_tchar(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// The response to `read`, `closed` the gates still closed, with the path and the status it is counted under.
pub(crate) fn respond(
    read: Result<Request, Refusal>,
    closed: impl FnOnce() -> Vec<&'static str>,
) -> (Vec<u8>, &'static str, u16) {
    let (status, reason, mut body, probe, method) = match read {
        Ok(Request { probe, method }) => {
            let closed = match probe {
                Probe::Live => Vec::new(),
                Probe::Ready => closed(),
            };
            if closed.is_empty() {
                (200, "OK", "ok\n".to_owned(), Some(probe), method)
            } else {
                let body = format!("closed: {}\n", closed.join(", "));
                (503, "Service Unavailable", body, Some(probe), method)
            }
        }
        Err(refusal) => {
            let (status, reason, probe) = match refusal {
                Refusal::BadRequest => (400, "Bad Request", None),
                Refusal::NotFound => (404, "Not Found", None),
                Refusal::MethodNotAllowed(probe) => (405, "Method Not Allowed", Some(probe)),
                Refusal::Timeout => (408, "Request Timeout", None),
                Refusal::UriTooLong => (414, "URI Too Long", None),
                Refusal::VersionNotSupported => (505, "HTTP Version Not Supported", None),
            };
            (status, reason, String::new(), probe, Method::Get)
        }
    };
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if status == 405 {
        head.push_str("Allow: GET, HEAD\r\n");
    }
    head.push_str("\r\n");
    // HEAD: the headers GET would have, the length of its body included, without it (RFC 9110 §9.3.2).
    if method == Method::Head {
        body.clear();
    }
    head.push_str(&body);
    let path = match probe {
        Some(Probe::Live) => "/livez",
        Some(Probe::Ready) => "/readyz",
        None => "other",
    };
    (head.into_bytes(), path, status)
}

/// Binds the health listener on `address`, before the drop of root as the DNS sockets are (D122).
///
/// # Errors
///
/// An address that does not bind.
pub(crate) fn bind(address: SocketAddr) -> anyhow::Result<TcpListener> {
    let listener = || -> io::Result<TcpListener> {
        let socket = Socket::new(Domain::for_address(address), Type::STREAM, None)?;
        if address.is_ipv6() {
            socket.set_only_v6(true)?;
        }
        // As `std::net` does on Unix: a restart binds while the last run's connections wait out TIME_WAIT.
        #[cfg(unix)]
        socket.set_reuse_address(true)?;
        socket.bind(&address.into())?;
        socket.listen(BACKLOG)?;
        Ok(socket.into())
    };
    listener().with_context(|| format!("cannot listen for health probes on {address}"))
}

/// Starts the `dedensd-health` thread, answering on `listener` from `readiness` until the process ends.
///
/// # Errors
///
/// A thread that does not start, a listener without an address.
pub(crate) fn serve(listener: TcpListener, readiness: Readiness) -> io::Result<()> {
    let address = listener.local_addr()?;
    thread::Builder::new()
        .name("dedensd-health".to_owned())
        .spawn(move || {
            for stream in listener.incoming() {
                match stream {
                    Ok(stream) => answer(stream, &readiness),
                    // Out of descriptors, say: an error that repeats at once would spin.
                    Err(_) => thread::sleep(ERROR_PAUSE),
                }
            }
        })?;
    tracing::info!(%address, "answering health probes");
    Ok(())
}

/// Reads the head of `stream` and answers it, counted; a connection closed before a whole head is not answered.
fn answer(mut stream: TcpStream, readiness: &Readiness) {
    let Some(read) = receive(&mut stream, Instant::now() + REQUEST_TIME) else {
        return;
    };
    let (response, path, status) = respond(read, || readiness.closed());
    // A response this small fits the socket's buffer: the timeout only stops a client that never reads.
    let _ =
        (stream.set_write_timeout(Some(REQUEST_TIME))).and_then(|()| stream.write_all(&response));
    metrics::counter!(REQUESTS, "path" => path, "status" => status.to_string()).increment(1);
}

/// The head `stream` sends by `deadline`, [`Refusal::Timeout`] after; `None` when it closes or fails first.
fn receive(stream: &mut TcpStream, deadline: Instant) -> Option<Result<Request, Refusal>> {
    let mut head = [0; HEAD_MAX];
    let mut len = 0;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Some(Err(Refusal::Timeout));
        }
        // Fails on a connection reset (macOS: EINVAL), which cannot be answered.
        stream.set_read_timeout(Some(left)).ok()?;
        match stream.read(head.get_mut(len..)?) {
            Ok(0) => return None,
            Ok(read) => {
                len += read;
                if let Some(read) = self::read(head.get(..len)?) {
                    return Some(read);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return Some(Err(Refusal::Timeout));
            }
            Err(_) => return None,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::net::{Shutdown, TcpListener, TcpStream};
    use std::time::{Duration, Instant};

    use metrics_util::debugging::{DebugValue, DebuggingRecorder};

    use super::{
        HEAD_MAX, Method, Probe, REQUEST_TIME, REQUESTS, Readiness, Refusal, Request, answer,
        describe, read, receive, respond,
    };

    /// The head of `testdata/health/<name>.http`.
    fn head(name: &str) -> Vec<u8> {
        std::fs::read(dedens_testkit::path(&format!("health/{name}.http"))).unwrap()
    }

    const READY: Result<Request, Refusal> = Ok(Request {
        probe: Probe::Ready,
        method: Method::Get,
    });

    /// kubelet's probe and curl's are read whole, and not before their empty line.
    #[test]
    fn the_heads_of_kubelet_and_curl_are_read() {
        for name in ["kubelet", "curl"] {
            let head = head(name);
            assert_eq!(read(&head), Some(READY), "{name}");
            for len in 0..head.len() {
                assert_eq!(read(&head[..len]), None, "{name} cut at {len}");
            }
        }
    }

    /// RFC 9112 §2.2: a line may end with LF alone, and empty lines before the request line are skipped. A query is
    /// not a path.
    #[test]
    fn bare_line_feeds_leading_empty_lines_and_queries_are_read() {
        assert_eq!(read(b"\r\n\nGET /readyz?verbose HTTP/1.0\n\n"), Some(READY));
        let live = Request {
            probe: Probe::Live,
            method: Method::Head,
        };
        assert_eq!(read(b"HEAD /livez HTTP/1.1\r\n\r\n"), Some(Ok(live)));
    }

    #[test]
    fn what_is_not_a_probe_is_refused() {
        for (head, refusal) in [
            (&b"GET /healthz HTTP/1.1\r\n\r\n"[..], Refusal::NotFound),
            (b"GET / HTTP/1.1\r\n\r\n", Refusal::NotFound),
            (
                b"POST /readyz HTTP/1.1\r\n\r\n",
                Refusal::MethodNotAllowed(Probe::Ready),
            ),
            (
                b"get /livez HTTP/1.1\r\n\r\n",
                Refusal::MethodNotAllowed(Probe::Live),
            ),
            (
                b"GET /readyz HTTP/2.0\r\n\r\n",
                Refusal::VersionNotSupported,
            ),
            (b"GET /readyz HTTP/1.10\r\n\r\n", Refusal::BadRequest),
            (b"GET /readyz HTTP/x.1\r\n\r\n", Refusal::BadRequest),
            (b"GET /readyz HTTP/1.x\r\n\r\n", Refusal::BadRequest),
            (b"GET /readyz\r\n\r\n", Refusal::BadRequest),
            (b"GET  /readyz HTTP/1.1\r\n\r\n", Refusal::BadRequest),
            (b"GET http://a/readyz HTTP/1.1\r\n\r\n", Refusal::BadRequest),
            (b"G(T /readyz HTTP/1.1\r\n\r\n", Refusal::BadRequest),
            (b"GET /ready\x7f HTTP/1.1\r\n\r\n", Refusal::BadRequest),
            (b"\x16\x03\x01\x02\x00\n\n", Refusal::BadRequest),
        ] {
            assert_eq!(read(head), Some(Err(refusal)), "{}", head.escape_ascii());
        }
    }

    /// [`HEAD_MAX`]: a request line that does not end within it is 414, a head with a longer header section 400.
    #[test]
    fn a_head_longer_than_the_bound_is_refused() {
        let mut long = b"GET /readyz?".to_vec();
        long.resize(HEAD_MAX - 1, b'a');
        assert_eq!(read(&long), None);
        long.push(b'a');
        assert_eq!(read(&long), Some(Err(Refusal::UriTooLong)));
        let mut fields = head("kubelet");
        fields.truncate(fields.len() - 2);
        fields.resize(HEAD_MAX, b'a');
        assert_eq!(read(&fields), Some(Err(Refusal::BadRequest)));
    }

    /// `/readyz` names the gates closed; `/livez` does not ask; `HEAD` has `GET`'s headers, without the body.
    #[test]
    fn the_responses_are_http_1_1_and_closed() {
        let (ok, path, status) = respond(READY, Vec::new);
        let ok = String::from_utf8(ok).unwrap();
        assert_eq!((path, status), ("/readyz", 200));
        assert_eq!(
            ok,
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 3\r\nConnection: close\r\n\r\nok\n"
        );
        let (unready, _, status) = respond(READY, || vec!["listeners", "kubernetes"]);
        assert_eq!(status, 503);
        assert!(
            String::from_utf8(unready)
                .unwrap()
                .ends_with("\r\n\r\nclosed: listeners, kubernetes\n")
        );
        let live = Ok(Request {
            probe: Probe::Live,
            method: Method::Head,
        });
        let (live, path, status) = respond(live, || unreachable!("/livez asks no gate"));
        assert_eq!((path, status), ("/livez", 200));
        assert!(
            String::from_utf8(live)
                .unwrap()
                .ends_with("Content-Length: 3\r\nConnection: close\r\n\r\n")
        );
        let refused = |refusal| {
            let (response, path, status) = respond(Err(refusal), Vec::new);
            (String::from_utf8(response).unwrap(), path, status)
        };
        let (not_allowed, path, status) = refused(Refusal::MethodNotAllowed(Probe::Ready));
        assert_eq!((path, status), ("/readyz", 405));
        assert!(not_allowed.contains("\r\nAllow: GET, HEAD\r\n"));
        for (refusal, status, reason) in [
            (Refusal::BadRequest, 400, "Bad Request"),
            (Refusal::NotFound, 404, "Not Found"),
            (Refusal::Timeout, 408, "Request Timeout"),
            (Refusal::UriTooLong, 414, "URI Too Long"),
            (
                Refusal::VersionNotSupported,
                505,
                "HTTP Version Not Supported",
            ),
        ] {
            let (response, path, counted) = refused(refusal);
            assert_eq!((path, counted), ("other", status));
            assert!(
                response.starts_with(&format!("HTTP/1.1 {status} {reason}\r\n")),
                "{response}"
            );
            assert!(
                response.ends_with("Content-Length: 0\r\nConnection: close\r\n\r\n"),
                "{response}"
            );
        }
    }

    /// A gate opened once stays open; one dropped unopened keeps the server unready.
    #[test]
    fn readiness_waits_for_every_gate() {
        let readiness = Readiness::default();
        let (listeners, held) = (readiness.gate("listeners"), readiness.gate("held"));
        assert_eq!(readiness.closed(), ["listeners", "held"]);
        listeners.open();
        drop(held);
        assert_eq!(readiness.closed(), ["held"]);
        readiness.gate("last").open();
        assert_eq!(readiness.closed(), ["held"]);
    }

    /// A connection to a fresh listener, and its accepted end.
    fn connected() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        (client, listener.accept().unwrap().0)
    }

    /// [`REQUEST_TIME`]: a head sent a byte short is 408 once it is up, not later.
    #[test]
    fn a_head_slower_than_the_bound_times_out() {
        let (mut client, mut server) = connected();
        let head = head("kubelet");
        client.write_all(&head[..head.len() - 1]).unwrap();
        let start = Instant::now();
        assert_eq!(
            receive(&mut server, start + REQUEST_TIME),
            Some(Err(Refusal::Timeout))
        );
        let waited = start.elapsed();
        assert!(
            waited >= REQUEST_TIME && waited < REQUEST_TIME * 2,
            "{waited:?}"
        );
        // Closed or reset before a whole head: nothing to answer.
        let (client, mut server) = connected();
        client.shutdown(Shutdown::Write).unwrap();
        assert_eq!(
            receive(&mut server, Instant::now() + Duration::from_secs(5)),
            None
        );
        // Reset while the read waits, so that it fails, not the timeout set before it (macOS: EINVAL once reset).
        let (client, mut server) = connected();
        let receiving = std::thread::spawn(move || {
            receive(&mut server, Instant::now() + Duration::from_secs(5))
        });
        std::thread::sleep(Duration::from_millis(100));
        socket2::SockRef::from(&client)
            .set_linger(Some(Duration::ZERO))
            .unwrap();
        drop(client);
        assert_eq!(receiving.join().unwrap(), None);
    }

    /// kubelet's probe, answered over a socket and counted by path and status.
    #[test]
    fn a_probe_is_answered_and_counted() {
        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        let readiness = Readiness::default();
        let gate = readiness.gate("listeners");
        let probe = |readiness: &Readiness| {
            let (mut client, server) = connected();
            client.write_all(&head("kubelet")).unwrap();
            metrics::with_local_recorder(&recorder, || {
                describe();
                answer(server, readiness);
            });
            let mut response = String::new();
            client.read_to_string(&mut response).unwrap();
            response
        };
        assert!(probe(&readiness).starts_with("HTTP/1.1 503 Service Unavailable\r\n"));
        gate.open();
        assert!(probe(&readiness).starts_with("HTTP/1.1 200 OK\r\n"));
        let mut counted: Vec<_> = (snapshotter.snapshot().into_vec().into_iter())
            .map(|(key, _, description, value)| {
                let labels: Vec<_> = (key.key().labels())
                    .map(|label| format!("{}={}", label.key(), label.value()))
                    .collect();
                let count = match value {
                    DebugValue::Counter(count) => count,
                    _ => u64::MAX,
                };
                (
                    key.key().name().to_owned(),
                    labels,
                    description.is_some(),
                    count,
                )
            })
            .collect();
        counted.sort();
        let metric = |status: &str| {
            let labels = vec!["path=/readyz".to_owned(), format!("status={status}")];
            (REQUESTS.to_owned(), labels, true, 1)
        };
        assert_eq!(counted, [metric("200"), metric("503")]);
    }
}
