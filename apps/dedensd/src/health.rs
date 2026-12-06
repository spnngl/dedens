//! The health listener (D222): kubelet's HTTP probes, `GET` or `HEAD` of `/livez` and `/readyz` over HTTP/1.1, on the
//! `dedensd-health` thread, a single-threaded compio runtime answering up to [`CONNECTIONS`] connections at once.
//! `/livez` is 200 while the thread runs; `/readyz` is 200 once every gate of [`Readiness`] is open, 503 naming those
//! closed. A connection is closed after its answer (RFC 9112 §9.6).
//!
//! [`read`] is the request head, sans-IO (RFC 9112 §2.2, §3): the request line alone, its header fields not read
//! (`Host` is not checked, §3.2), origin-form and absolute-form targets (§3.2.1, §3.2.2), a query ignored. A status
//! answers what it refuses (RFC 9110 §15): 400 for what is not HTTP/1.x, 404 for another path, 405 for another method
//! (`Allow: GET, HEAD`, §10.2.1; RFC 9110 §9.1 says 501 for an unrecognized one, kept as 405: the request names a
//! probe's path), 408 for a head slower than [`REQUEST_TIME`], 414 for a request line longer than [`HEAD_MAX`]
//! (RFC 9112 §3), 431 for a longer header section (RFC 6585 §5), 505 for another major version (§15.6.6).

use std::collections::BTreeMap;
use std::mem::ManuallyDrop;
use std::net::{SocketAddr, TcpListener};
use std::sync::mpsc;
use std::time::{Duration, Instant};
use std::{io, thread};

use anyhow::Context as _;
use compio::BufResult;
use compio::io::{AsyncRead as _, AsyncReadExt as _, AsyncWrite as _, AsyncWriteExt as _};
use compio::net::TcpStream;
use compio::time::{sleep, timeout, timeout_at};
use socket2::{Domain, Socket, Type};

use crate::serve::{ERROR_PAUSE, Slots};
use crate::sync::{Arc, Mutex, PoisonError};

/// The name of the gate `dedensd` waits for until its DNS listeners are bound.
pub(crate) const LISTENERS: &str = "listeners";

/// The longest request head read, its request line included: kubelet's is 108 bytes and curl's 84
/// (`testdata/health`). Go's `http.Server`, which `CoreDNS` answers its probes with, reads 1 MiB
/// (`DefaultMaxHeaderBytes`); a probe needs none of it. kubelet adds the `httpHeaders` of the probe it is given: a
/// header section past this (a token of about 900 bytes) is answered 431.
pub(crate) const HEAD_MAX: usize = 1024;

/// How long a request head may take to come, whole: kubelet sends its head in one segment right after it connects
/// (`testdata/health`), and its probe gives up after `timeoutSeconds`, 1 s by default (`k8s.io/api/core/v1` `Probe`),
/// connect, request and response included; a quarter of it is ample for a head on a pod network, and bounds how long
/// a client that sends nothing holds one of the [`CONNECTIONS`]. `CoreDNS` waits 5 s (`ReadTimeout` of
/// `plugin/health` and `plugin/ready`).
pub(crate) const REQUEST_TIME: Duration = Duration::from_millis(250);

/// How long writing a response may take: it is under 200 bytes, so it fits the socket's buffer of a connection that
/// has sent no more than its head; the deadline only stops a client that holds its window shut.
const WRITE_TIME: Duration = Duration::from_millis(250);

/// The connections open at once: past them, a new one is accepted and closed at once, counted as `full`. kubelet has a
/// liveness, a readiness and a startup probe open at a time at most, one connection each, so 64 is twenty times what
/// it needs, for several probers (a node's kubelet, a load balancer's checks) and the answers still being closed. The
/// cost of each is a socket and a task of a few hundred bytes, [`HEAD_MAX`] at most. A slot is held at most
/// `REQUEST_TIME + WRITE_TIME` = 500 ms (a client that sends a partial head and advertises a zero window, which a pod
/// with the default `NET_RAW` capability can do), so a client that wants every slot busy opens `CONNECTIONS` over
/// that, 128 connections a second, or 256 with a client that sends nothing: this does not stop it (D222).
const CONNECTIONS: usize = 64;

/// The connections the kernel queues for the accept loop, as many as [`CONNECTIONS`]: the loop takes each at once,
/// but a burst of them, or a loop slowed by a loaded machine, finds the queue full, and Linux then drops the
/// connection's SYN, which the client sends again 1 s later, after kubelet's probe has timed out. A client past
/// [`CONNECTIONS`] is closed once accepted, so a longer queue only delays that. Go's `net.Listen`, which `CoreDNS`'s
/// `health` and `ready` listen with, queues `somaxconn` (`net/sock_linux.go` `maxListenerBacklog`: 128 before Linux
/// 5.4, 4096 after), and `std::net` 128.
const BACKLOG: i32 = 64;

/// The metric of the probes answered.
const REQUESTS: &str = "dedensd_health_requests_total";

/// Describes the metric of the probes answered.
pub(crate) fn describe() {
    metrics::describe_counter!(
        REQUESTS,
        "Health probes answered, by path (/livez, /readyz, other) and status: an HTTP status, `closed` for a connection \
         that closed or reset before a whole head, `full` for one closed at once past the connections allowed (D222)."
    );
}

/// A gate's name: std's `Arc` even under loom, whose own has neither `Ord` nor a conversion from `&str`; a name is
/// not state that threads share.
type Name = std::sync::Arc<str>;

/// What makes `dedensd` ready: named gates, each opened once by what it waits for and never closed while a handle to
/// it lives. `/readyz` is 200 when all are open, and the body of a 503 names those closed, to any client that asks:
/// a name is a subsystem's (`kubernetes`), never a zone's.
///
/// A name made again is the same gate, so a build that registers its gate on every reload finds it open once it was
/// opened; a gate with no handle left is gone, so a subsystem that is dropped no longer holds the server unready. A
/// reload builds what replaces the old before it drops it, so the gate has a handle throughout. What waits for
/// something to start (step 08's Kubernetes source) takes its gate from a `Readiness` created before the first
/// `build` and handed, cloned, to the reload thread.
#[derive(Clone, Debug, Default)]
pub(crate) struct Readiness(Arc<Mutex<BTreeMap<Name, State>>>);

/// A gate: whether it is open, and how many [`Gate`]s hold it.
#[derive(Debug)]
struct State {
    open: bool,
    handles: usize,
}

/// A handle to a gate of [`Readiness`], closed until [`Gate::open`]. The gate lives as long as a handle does.
#[derive(Debug)]
pub(crate) struct Gate {
    readiness: Readiness,
    name: Name,
}

impl Readiness {
    /// A handle to the gate `name`, closed unless it was opened before and still has a handle.
    pub(crate) fn gate(&self, name: &str) -> Gate {
        let name = Name::from(name);
        let mut gates = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let state = gates.entry(Name::clone(&name)).or_insert(State {
            open: false,
            handles: 0,
        });
        state.handles += 1;
        Gate {
            readiness: self.clone(),
            name,
        }
    }

    /// The names of the gates still closed, in order.
    fn closed(&self) -> Vec<String> {
        let gates = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        (gates.iter())
            .filter(|(_, state)| !state.open)
            .map(|(name, _)| name.to_string())
            .collect()
    }
}

impl Gate {
    /// Opens the gate, for good while a handle lives.
    pub(crate) fn open(&self) {
        let mut gates = (self.readiness.0.lock()).unwrap_or_else(PoisonError::into_inner);
        if let Some(state) = gates.get_mut(&self.name) {
            state.open = true;
        }
    }
}

impl Drop for Gate {
    fn drop(&mut self) {
        let mut gates = (self.readiness.0.lock()).unwrap_or_else(PoisonError::into_inner);
        if let Some(state) = gates.get_mut(&self.name) {
            state.handles = state.handles.saturating_sub(1);
            if state.handles == 0 {
                gates.remove(&self.name);
            }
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
    /// 400: not an HTTP/1.x request line (RFC 9112 §2.2), or `HEAD_MAX` bytes that do not begin one.
    BadRequest,
    /// 404: another path.
    NotFound,
    /// 405: a method other than `GET` and `HEAD` on a probe's path.
    MethodNotAllowed(Probe),
    /// 408: no whole head within [`REQUEST_TIME`].
    Timeout,
    /// 414: a request line, as far as it goes `method SP /`, longer than [`HEAD_MAX`] (RFC 9112 §3).
    UriTooLong,
    /// 431: a header section that takes the head past [`HEAD_MAX`] (RFC 6585 §5).
    HeaderFieldsTooLarge,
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
    (bytes.len() >= HEAD_MAX).then(|| {
        Err(if first.is_some() {
            Refusal::HeaderFieldsTooLarge
        } else if begins_request_line(bytes.rsplit(|&byte| byte == b'\n').next().unwrap_or(bytes)) {
            Refusal::UriTooLong
        } else {
            Refusal::BadRequest
        })
    })
}

/// Whether `partial`, the start of a line with no end, reads `method SP /`: a request line too long, not noise (a TLS
/// handshake, say) that happens to have no LF.
fn begins_request_line(partial: &[u8]) -> bool {
    let Some(space) = partial.iter().position(|&byte| byte == b' ') else {
        return false;
    };
    let (method, rest) = partial.split_at(space);
    !method.is_empty() && method.iter().all(|&byte| is_tchar(byte)) && rest.get(1) == Some(&b'/')
}

/// The request line `line`: `method SP request-target SP HTTP-version` (RFC 9112 §3).
fn request(line: &[u8]) -> Result<Request, Refusal> {
    let mut parts = line.split(|&byte| byte == b' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(Refusal::BadRequest);
    };
    // A token (RFC 9110 §5.6.2), a target of visible ASCII, `HTTP/` DIGIT `.` DIGIT.
    let token = !method.is_empty() && method.iter().all(|&byte| is_tchar(byte));
    let path = if target.iter().all(u8::is_ascii_graphic) {
        path(target)
    } else {
        None
    };
    let major = match version {
        [b'H', b'T', b'T', b'P', b'/', major, b'.', minor]
            if major.is_ascii_digit() && minor.is_ascii_digit() =>
        {
            *major
        }
        _ => return Err(Refusal::BadRequest),
    };
    let (true, Some(path)) = (token, path) else {
        return Err(Refusal::BadRequest);
    };
    if major != b'1' {
        return Err(Refusal::VersionNotSupported);
    }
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

/// The path of the request target `target`, its query dropped: `/path` (origin-form, RFC 9112 §3.2.1) or
/// `scheme://authority/path`, a server MUST accept (absolute-form, §3.2.2), whose scheme and authority are kept to
/// their shape (RFC 3986 §3.1, §3.2): a scheme, `://`, a host. `None` for what is neither; `/` for an absolute-form
/// target with no path.
fn path(target: &[u8]) -> Option<&[u8]> {
    let target = target.split(|&byte| byte == b'?').next()?;
    if target.first() == Some(&b'/') {
        return Some(target);
    }
    let at = target.windows(3).position(|window| window == b"://")?;
    let (scheme, rest) = (target.get(..at)?, target.get(at + 3..)?);
    let scheme_ok = scheme.first().is_some_and(u8::is_ascii_alphabetic)
        && scheme
            .iter()
            .all(|&byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'));
    let end = rest.iter().position(|&byte| byte == b'/');
    let authority = rest.get(..end.unwrap_or(rest.len()))?;
    if !scheme_ok || authority.is_empty() {
        return None;
    }
    Some(end.and_then(|end| rest.get(end..)).unwrap_or(b"/"))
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
    closed: impl FnOnce() -> Vec<String>,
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
                Refusal::HeaderFieldsTooLarge => (431, "Request Header Fields Too Large", None),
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

/// Binds the health listener on `address`, before the drop of root as the DNS sockets are (D122). An IPv6 address
/// takes IPv6 alone, as `serve::bind` does.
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

/// Starts the `dedensd-health` thread, answering on `listener` from `readiness` until the process ends, each head
/// within `request_time`; returns once the thread listens.
///
/// # Errors
///
/// A thread that does not start, a runtime or a listener it cannot make.
pub(crate) fn serve(
    listener: TcpListener,
    readiness: Readiness,
    request_time: Duration,
) -> io::Result<()> {
    let address = listener.local_addr()?;
    let (started, listening) = mpsc::sync_channel(1);
    thread::Builder::new()
        .name("dedensd-health".to_owned())
        .spawn(move || {
            // Never dropped, as the serving threads' (D107): the process ends with the thread, or not at all.
            let runtime = match crate::serve::runtime() {
                Ok(runtime) => ManuallyDrop::new(runtime),
                Err(error) => return drop(started.send(Err(error))),
            };
            runtime.block_on(async move {
                match compio::net::TcpListener::from_std(listener) {
                    Ok(listener) => {
                        let _ = started.send(Ok(()));
                        accept(listener, readiness, request_time).await;
                    }
                    Err(error) => drop(started.send(Err(error))),
                }
            });
        })?;
    listening
        .recv()
        .map_err(|_| io::Error::other("the health thread ended before it listened"))??;
    tracing::info!(%address, "answering health probes");
    Ok(())
}

/// Accepts the connections of `listener`, up to [`CONNECTIONS`] at once, each answered on a task of its own, its head
/// within `request_time`: one that sends nothing holds a slot, never the loop.
async fn accept(listener: compio::net::TcpListener, readiness: Readiness, request_time: Duration) {
    let slots = Slots::new(CONNECTIONS);
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                let Some(slot) = slots.take() else {
                    count("other", "full");
                    continue;
                };
                let readiness = readiness.clone();
                compio::runtime::spawn(async move {
                    answer(stream, &readiness, request_time).await;
                    drop(slot);
                })
                .detach();
            }
            // Out of descriptors, say: an error that repeats at once would spin.
            Err(error) if exhausted(&error) => {
                tracing::warn!(%error, "health accept");
                sleep(ERROR_PAUSE).await;
            }
            Err(error) => tracing::debug!(%error, "health accept"),
        }
    }
}

/// Whether `error` is an accept out of descriptors or memory (`EMFILE`, `ENFILE`, `ENOBUFS`, `ENOMEM`), which
/// repeats until something is freed: the only errors the accept loop pauses on. The others are one connection's
/// (`ECONNABORTED`: a client that reset before it was accepted), and a pause would be a delay a client can cause.
/// Off Unix `errno` is not told apart: any error pauses.
fn exhausted(error: &io::Error) -> bool {
    #[cfg(unix)]
    {
        use nix::errno::Errno;
        matches!(
            error.raw_os_error().map(Errno::from_raw),
            Some(Errno::EMFILE | Errno::ENFILE | Errno::ENOBUFS | Errno::ENOMEM)
        )
    }
    #[cfg(not(unix))]
    {
        let _ = error;
        true
    }
}

/// Counts a probe answered, or a connection that was not, under `path` and `status`.
fn count(path: &'static str, status: &str) {
    metrics::counter!(REQUESTS, "path" => path, "status" => status.to_owned()).increment(1);
}

/// Reads the head of `stream` within `request_time` and answers it, counted; a connection closed before a whole
/// head is counted `closed` and not answered.
async fn answer(mut stream: TcpStream, readiness: &Readiness, request_time: Duration) {
    let deadline = Instant::now() + request_time;
    let Some(read) = receive(&mut stream, deadline).await else {
        count("other", "closed");
        return;
    };
    let (response, path, status) = respond(read, || readiness.closed());
    // The timeout only stops a client that holds its window shut.
    let _ = timeout(WRITE_TIME, stream.write_all(response)).await;
    count(path, &status.to_string());
    close(stream, deadline).await;
}

/// The head `stream` sends by `deadline`, [`Refusal::Timeout`] after; `None` when it closes or fails first.
async fn receive(stream: &mut TcpStream, deadline: Instant) -> Option<Result<Request, Refusal>> {
    let mut head = Vec::with_capacity(HEAD_MAX);
    loop {
        let Ok(BufResult(read, buffer)) = timeout_at(deadline, stream.append(head)).await else {
            return Some(Err(Refusal::Timeout));
        };
        head = buffer;
        match read {
            Ok(0) | Err(_) => return None,
            Ok(_) => {
                if let Some(read) = self::read(&head) {
                    return Some(read);
                }
            }
        }
    }
}

/// Closes `stream` as RFC 9112 §9.6 has a server do: its write side first, then what the client sent is read away
/// until the client closes or `deadline`, so that closing with data unread does not reset the connection and take
/// the response with it (a 400 or 414 is answered with the rest of a long head still queued).
async fn close(mut stream: TcpStream, deadline: Instant) {
    if stream.shutdown().await.is_err() {
        return;
    }
    let mut unread = Vec::with_capacity(HEAD_MAX);
    loop {
        match timeout_at(deadline, stream.read(unread)).await {
            Ok(BufResult(Ok(read), buffer)) if read > 0 => unread = buffer,
            _ => return,
        }
    }
}

#[cfg(test)]
#[cfg(not(dedens_loom))]
mod tests {
    use std::future::Future;
    use std::io::{Read as _, Write as _};
    use std::time::{Duration, Instant};

    use compio::BufResult;
    use compio::io::{AsyncReadExt as _, AsyncWrite as _, AsyncWriteExt as _};
    use compio::net::{TcpListener, TcpStream};
    use compio::runtime::{Runtime, spawn};
    use metrics_util::debugging::{DebugValue, DebuggingRecorder, Snapshotter};

    use super::{
        CONNECTIONS, HEAD_MAX, LISTENERS, Method, Probe, REQUEST_TIME, REQUESTS, Readiness,
        Refusal, Request, accept, answer, describe, read, receive, respond,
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

    /// RFC 9112 §3.2.2: a server MUST accept the absolute-form; its scheme and authority are not looked at beyond
    /// their shape, and nothing after the head's request line is.
    #[test]
    fn the_absolute_form_is_read() {
        for target in [
            "http://a/readyz",
            "https://kubernetes.default.svc:8080/readyz?verbose",
            "HTTP+x-1.2://[::1]:80/readyz",
        ] {
            let head = format!("GET {target} HTTP/1.1\r\n\r\n");
            assert_eq!(read(head.as_bytes()), Some(READY), "{target}");
        }
        assert_eq!(
            read(b"GET http://a/readyz HTTP/1.1\r\nHost: b\r\nHost: c\r\n\r\n"),
            Some(READY),
            "the header fields are not read"
        );
        for (target, refusal) in [
            ("http://a", Refusal::NotFound),
            ("http://a?readyz", Refusal::NotFound),
            ("http://a/", Refusal::NotFound),
            ("http:///readyz", Refusal::BadRequest),
            ("://a/readyz", Refusal::BadRequest),
            ("1http://a/readyz", Refusal::BadRequest),
            ("ht tp://a/readyz", Refusal::BadRequest),
            ("a/readyz", Refusal::BadRequest),
            ("readyz", Refusal::BadRequest),
        ] {
            let head = format!("GET {target} HTTP/1.1\r\n\r\n");
            assert_eq!(read(head.as_bytes()), Some(Err(refusal)), "{target}");
        }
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
            (b"G(T /readyz HTTP/1.1\r\n\r\n", Refusal::BadRequest),
            (b"GET /ready\x7f HTTP/1.1\r\n\r\n", Refusal::BadRequest),
            (b"\x16\x03\x01\x02\x00\n\n", Refusal::BadRequest),
        ] {
            assert_eq!(read(head), Some(Err(refusal)), "{}", head.escape_ascii());
        }
    }

    /// [`HEAD_MAX`]: a request line that does not end within it is 414 when what there is of it reads `method SP /`,
    /// else 400 (noise with no LF is not a long URI); a longer header section is 431.
    #[test]
    fn a_head_longer_than_the_bound_is_refused() {
        let mut long = b"GET /readyz?".to_vec();
        long.resize(HEAD_MAX - 1, b'a');
        assert_eq!(read(&long), None);
        long.push(b'a');
        assert_eq!(read(&long), Some(Err(Refusal::UriTooLong)));
        // After empty lines, the line is the partial one.
        let mut after_empty = b"\r\n\r\nGET /".to_vec();
        after_empty.resize(HEAD_MAX, b'a');
        assert_eq!(read(&after_empty), Some(Err(Refusal::UriTooLong)));
        let fill = |start: &[u8], byte: u8| {
            let mut noise = start.to_vec();
            noise.resize(HEAD_MAX, byte);
            noise
        };
        for (noise, why) in [
            (fill(b"\x16\x03\x01", 0xff), "a TLS handshake"),
            (fill(b"", b'\n'), "empty lines"),
            (fill(b"", b'a'), "no space"),
            (fill(b"GET ", b'a'), "no path"),
            (fill(b"G(T /", b'a'), "a method that is no token"),
            (fill(b" /", b'a'), "no method"),
        ] {
            assert_eq!(read(&noise), Some(Err(Refusal::BadRequest)), "{why}");
        }
        let mut fields = head("kubelet");
        fields.truncate(fields.len() - 2);
        fields.resize(HEAD_MAX, b'a');
        assert_eq!(read(&fields), Some(Err(Refusal::HeaderFieldsTooLarge)));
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
        let (unready, _, status) = respond(READY, || {
            vec!["listeners".to_owned(), "kubernetes".to_owned()]
        });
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
                Refusal::HeaderFieldsTooLarge,
                431,
                "Request Header Fields Too Large",
            ),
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

    /// A gate is a name: made again, it is the one there is, open if it was; with no handle left it is gone, so what
    /// was dropped no longer holds the server unready.
    #[test]
    fn readiness_waits_for_every_gate() {
        let readiness = Readiness::default();
        let (listeners, kubernetes) = (readiness.gate(LISTENERS), readiness.gate("kubernetes"));
        assert_eq!(readiness.closed(), ["kubernetes", "listeners"]);
        listeners.open();
        assert_eq!(readiness.closed(), ["kubernetes"]);
        // A reload builds again: the same gate, still closed, and still open for the one opened.
        let (again, listeners_again) = (readiness.gate("kubernetes"), readiness.gate(LISTENERS));
        assert_eq!(readiness.closed(), ["kubernetes"]);
        // The old build is dropped after the new one is made: its handles go, the gates stay.
        drop((kubernetes, listeners));
        assert_eq!(readiness.closed(), ["kubernetes"]);
        again.open();
        assert_eq!(readiness.closed(), Vec::<String>::new());
        // Dropped unopened, a gate is no longer waited for; made again, it starts closed.
        let held = readiness.gate("held");
        assert_eq!(readiness.closed(), ["held"]);
        drop(held);
        assert_eq!(readiness.closed(), Vec::<String>::new());
        drop((again, listeners_again));
        assert_eq!(readiness.gate(LISTENERS).readiness.closed(), [LISTENERS]);
    }

    /// Runs `future` on a runtime of its own, a hang caught after 20 s.
    fn run<F: Future>(future: F) -> F::Output {
        Runtime::new().unwrap().block_on(async {
            compio::time::timeout(Duration::from_secs(20), future)
                .await
                .expect("done within 20 s")
        })
    }

    /// A connection to a fresh listener: the client's end and the accepted one.
    async fn connected() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        (client, listener.accept().await.unwrap().0)
    }

    /// What `client` is sent until the server closes it, or the error that ended the read: a reset.
    async fn response(client: &mut TcpStream) -> std::io::Result<String> {
        let BufResult(read, bytes) = client.read_to_end(Vec::new()).await;
        read?;
        Ok(String::from_utf8(bytes).unwrap())
    }

    /// How much later than its bound a wait may end, for a loaded runner: a bound only has to tell a wait that ends
    /// from one that does not, which `run`'s 20 s catches.
    const SLACK: Duration = Duration::from_secs(2);

    /// [`REQUEST_TIME`]: a head sent a byte short is 408 once it is up, not later.
    #[test]
    fn a_head_slower_than_the_bound_times_out() {
        run(async {
            let (mut client, mut server) = connected().await;
            let head = head("kubelet");
            let BufResult(sent, _) = client.write_all(head[..head.len() - 1].to_vec()).await;
            sent.unwrap();
            let start = Instant::now();
            assert_eq!(
                receive(&mut server, start + REQUEST_TIME).await,
                Some(Err(Refusal::Timeout))
            );
            let waited = start.elapsed();
            assert!(
                waited >= REQUEST_TIME && waited < REQUEST_TIME + SLACK,
                "{waited:?}"
            );
            // Closed or reset before a whole head: nothing to answer.
            let (mut client, mut server) = connected().await;
            client.shutdown().await.unwrap();
            let in_time = Instant::now() + Duration::from_secs(5);
            assert_eq!(receive(&mut server, in_time).await, None);
            // Reset while the read waits, so that it fails, not the timeout set before it.
            let (client, mut server) = connected().await;
            let receiving = spawn(async move { receive(&mut server, in_time).await });
            compio::time::sleep(Duration::from_millis(50)).await;
            socket2::SockRef::from(&client)
                .set_linger(Some(Duration::ZERO))
                .unwrap();
            drop(client);
            assert_eq!(receiving.await.unwrap(), None);
        });
    }

    /// The (name, labels, described, count) of each counter `snapshotter` has, in order.
    fn counted(snapshotter: &Snapshotter) -> Vec<(String, Vec<String>, bool, u64)> {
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
        counted
    }

    /// The counter of `path` and `status`, `count` times, described.
    fn metric(path: &str, status: &str, count: u64) -> (String, Vec<String>, bool, u64) {
        let labels = vec![format!("path={path}"), format!("status={status}")];
        (REQUESTS.to_owned(), labels, true, count)
    }

    /// kubelet's probe, answered over a socket and counted by path and status.
    #[test]
    fn a_probe_is_answered_and_counted() {
        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        let readiness = Readiness::default();
        let gate = readiness.gate(LISTENERS);
        let probe = |readiness: &Readiness| {
            run(async {
                let (mut client, server) = connected().await;
                let BufResult(sent, _) = client.write_all(head("kubelet")).await;
                sent.unwrap();
                let readiness = readiness.clone();
                let answering =
                    spawn(async move { answer(server, &readiness, REQUEST_TIME).await });
                let response = response(&mut client).await.unwrap();
                drop(client);
                answering.await.unwrap();
                response
            })
        };
        metrics::with_local_recorder(&recorder, || {
            describe();
            assert!(probe(&readiness).starts_with("HTTP/1.1 503 Service Unavailable\r\n"));
            gate.open();
            assert!(probe(&readiness).starts_with("HTTP/1.1 200 OK\r\n"));
        });
        assert_eq!(
            counted(&snapshotter),
            [metric("/readyz", "200", 1), metric("/readyz", "503", 1)]
        );
    }

    /// A client that closes after its answer ends the connection at once, not at the head's deadline: the drain stops
    /// at the end of what it sent (the deadline here is 60 s).
    #[test]
    fn a_client_that_closes_ends_the_connection_at_once() {
        run(async {
            let (mut client, server) = connected().await;
            let BufResult(sent, _) = client.write_all(head("kubelet")).await;
            sent.unwrap();
            let start = Instant::now();
            let long = Duration::from_secs(60);
            let answering = spawn(async move { answer(server, &Readiness::default(), long).await });
            let response = response(&mut client).await.unwrap();
            assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
            drop(client);
            answering.await.unwrap();
            let waited = start.elapsed();
            assert!(waited < Duration::from_secs(5), "{waited:?}");
        });
    }

    /// A connection closed before a whole head is counted `closed`, not answered.
    #[test]
    fn a_connection_closed_before_its_head_is_counted() {
        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        metrics::with_local_recorder(&recorder, || {
            describe();
            run(async {
                let (client, server) = connected().await;
                drop(client);
                answer(server, &Readiness::default(), REQUEST_TIME).await;
            });
        });
        assert_eq!(counted(&snapshotter), [metric("other", "closed", 1)]);
    }

    /// RFC 9112 §9.6: a head longer than the bound is refused with the rest of it still queued, and the client reads
    /// the refusal to its end, not a reset (`response` fails on one). Then a client that does not close is not
    /// waited for past the head's deadline.
    #[test]
    fn a_refusal_is_read_and_a_client_that_stays_is_not_waited_for() {
        run(async {
            for (head, status) in [
                (b"GET /".to_vec(), "414 URI Too Long"),
                (b"\x16\x03".to_vec(), "400 Bad Request"),
            ] {
                let (mut client, server) = connected().await;
                let mut long = head;
                long.resize(HEAD_MAX * 8, b'a');
                let BufResult(sent, _) = client.write_all(long).await;
                sent.unwrap();
                let start = Instant::now();
                let answering = spawn(async move {
                    answer(server, &Readiness::default(), REQUEST_TIME).await;
                });
                let response = response(&mut client).await;
                let response = response.expect("the refusal is read to its end, not reset");
                assert!(
                    response.starts_with(&format!("HTTP/1.1 {status}\r\n")),
                    "{response}"
                );
                // The client stays: what it sent is read away, all of it, then the server waits for it to close.
                answering.await.unwrap();
                let waited = start.elapsed();
                assert!(
                    waited >= REQUEST_TIME && waited < REQUEST_TIME + SLACK,
                    "{status}: {waited:?}"
                );
                drop(client);
            }
            let (mut client, server) = connected().await;
            let BufResult(sent, _) = client.write_all(head("kubelet")).await;
            sent.unwrap();
            let start = Instant::now();
            let answering = spawn(async move {
                answer(server, &Readiness::default(), REQUEST_TIME).await;
            });
            let response = response(&mut client).await;
            let response = response.expect("the answer is read to its end, not reset");
            assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
            // The client keeps its end open: the server waits for it to close, to the deadline.
            answering.await.unwrap();
            let waited = start.elapsed();
            assert!(
                waited >= REQUEST_TIME && waited < REQUEST_TIME + SLACK,
                "{waited:?}"
            );
            drop(client);
        });
    }

    /// The response to kubelet's probe at `health`, and how long it took.
    fn probed(health: std::net::SocketAddr) -> (String, Duration) {
        let start = Instant::now();
        let mut stream = std::net::TcpStream::connect(health).unwrap();
        // A server that never answers fails the test here, not by hanging it.
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        stream.write_all(&head("kubelet")).unwrap();
        let mut response = String::new();
        let _ = stream.read_to_string(&mut response);
        (response, start.elapsed())
    }

    /// M1 of PR #227's review: connections are answered concurrently. `idle` connections that send nothing are held
    /// open, their head's time 10 s so that none expires during the test, and a probe is answered within 5 s, so it
    /// waited for none of them: one at a time, it would wait 10 s for each, whatever the runner's load. With 63
    /// held, the probe is the 64th, the last [`CONNECTIONS`] allows.
    #[test]
    fn a_probe_is_answered_beside_idle_connections() {
        for idle in [2, CONNECTIONS - 1] {
            let listener = super::bind("127.0.0.1:0".parse().unwrap()).unwrap();
            let health = listener.local_addr().unwrap();
            super::serve(listener, Readiness::default(), Duration::from_secs(10)).unwrap();
            let held: Vec<_> = (0..idle)
                .map(|_| std::net::TcpStream::connect(health).unwrap())
                .collect();
            let (response, took) = probed(health);
            assert!(
                response.starts_with("HTTP/1.1 200 OK\r\n"),
                "{idle}: {response}"
            );
            assert!(
                took < Duration::from_secs(5),
                "{idle} idle connections: {took:?}"
            );
            drop(held);
        }
    }

    /// [`CONNECTIONS`]: with every slot held, a new connection is closed at once and counted `full`, the connections
    /// held are answered still, and a probe is answered once they are given back, so the cap holds open connections
    /// only. The head's time is long: it is the clients that close, not the deadline, that free the slots. A probe
    /// refused because the server had not yet seen a connection close is tried again, and counted `full` as well.
    #[test]
    fn a_connection_past_the_cap_is_closed_at_once() {
        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        let retries = metrics::with_local_recorder(&recorder, || {
            describe();
            run(async {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let health = listener.local_addr().unwrap();
                let long = Duration::from_secs(60);
                spawn(accept(listener, Readiness::default(), long)).detach();
                let mut held = Vec::new();
                for _ in 0..CONNECTIONS {
                    held.push(TcpStream::connect(health).await.unwrap());
                }
                let mut past = TcpStream::connect(health).await.unwrap();
                let _ = past.write_all(head("kubelet")).await;
                // Closed with its head unread, it may be reset as well: nothing is answered either way.
                let answered = response(&mut past).await.unwrap_or_default();
                assert_eq!(answered, "", "closed at once, not answered");
                // A connection held is read as ever: its head, whole, is answered.
                let BufResult(sent, _) = held[0].write_all(head("kubelet")).await;
                sent.unwrap();
                let first = response(&mut held[0]).await.unwrap();
                assert!(first.starts_with("HTTP/1.1 200 OK\r\n"), "{first}");
                drop(held);
                // The slots come back as the server sees the connections closed: on a poll driver it may accept the
                // probe before it reads their ends, and close it as `full`.
                let (mut answered, mut retries) = (String::new(), 0);
                for _ in 0..250 {
                    let mut probe = TcpStream::connect(health).await.unwrap();
                    let _ = probe.write_all(head("kubelet")).await;
                    answered = response(&mut probe).await.unwrap_or_default();
                    if !answered.is_empty() {
                        break;
                    }
                    retries += 1;
                    compio::time::sleep(Duration::from_millis(20)).await;
                }
                assert!(answered.starts_with("HTTP/1.1 200 OK\r\n"), "{answered}");
                retries
            })
        });
        let counted = counted(&snapshotter);
        assert!(
            counted.contains(&metric("other", "full", 1 + retries)),
            "{retries} retries: {counted:?}"
        );
    }

    /// The accept loop pauses on the errors that repeat until something is freed, not on one connection's.
    #[cfg(unix)]
    #[test]
    fn only_exhaustion_pauses_the_accept_loop() {
        use nix::errno::Errno;
        let error = |errno: Errno| std::io::Error::from_raw_os_error(errno as i32);
        for errno in [Errno::EMFILE, Errno::ENFILE, Errno::ENOBUFS, Errno::ENOMEM] {
            assert!(super::exhausted(&error(errno)), "{errno}");
        }
        for errno in [Errno::ECONNABORTED, Errno::EINTR, Errno::EPROTO] {
            assert!(!super::exhausted(&error(errno)), "{errno}");
        }
        assert!(!super::exhausted(&std::io::Error::other("no OS error")));
    }
}

/// Every interleaving of two threads that take a handle to one gate and drop one (D135, `just loom`): the entry
/// exists while a handle does, open once opened, and is gone with the last.
#[cfg(test)]
#[cfg(dedens_loom)]
mod loom_tests {
    use loom::thread;

    use super::*;
    use crate::sync::model;

    #[test]
    fn a_gate_lives_as_long_as_a_handle_whichever_thread_drops_first() {
        model(|| {
            let readiness = Readiness::default();
            let first = readiness.gate("kubernetes");
            let other = readiness.clone();
            let second = thread::spawn(move || {
                let gate = other.gate("kubernetes");
                gate.open();
                let gates = other.0.lock().expect("no panic");
                let state = gates.get("kubernetes").expect("a handle is held");
                assert!(state.open && state.handles >= 1);
            });
            drop(first);
            second.join().expect("no panic");
            // Both handles are dropped: the entry is gone, the gate no longer waited for.
            assert!(readiness.0.lock().expect("no panic").is_empty());
            assert_eq!(readiness.closed(), Vec::<String>::new());
        });
    }
}
