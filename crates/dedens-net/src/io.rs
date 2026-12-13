//! The seam between the pools and the runtime (D134): the clock, tasks, timers, randomness and sockets the UDP and
//! TCP pools use, behind one trait. `dedensd`'s serving loop of UDP and TCP takes its listening sockets, bound
//! before, through it too (D182).
//!
//! [`Compio`] is production: each method forwards to compio, and the pools, generic over [`Io`], compile to the
//! calls they made before. A test supplies another [`Io`], such as `dedens-sim`'s on a simulated network, and runs
//! the same pools on it. Buffers are owned and come back with the result, as compio's do (D4).
//!
//! The pools read no clock, spawn no task and open no socket but through their `Io`: `udp`, `tcp` and `client` deny
//! `clippy::disallowed_methods`, whose list in the crate's `clippy.toml` fails their build when one does. The other
//! modules on compio call it directly (D134): `quic`, `dial`, `http3` and `odoh::client` run on compio's QUIC,
//! which has its own endpoint and clock, and no simulation runs `doc` yet. The lint is allowed elsewhere, as clippy
//! takes its list per crate, not per module.

use std::fmt::Debug;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use compio::BufResult;
use compio::buf::{IoBuf, IoBufMut};
use compio::driver::ToSharedFd;
use compio::driver::op::RecvFromMultiResult;
use compio::io::util::Splittable;
use compio::io::{AsyncRead, AsyncWrite};
use compio::net::{TcpListener, TcpStream, UdpSocket};
use compio::runtime::JoinHandle;
use compio::runtime::fd::PollFd;

use crate::exchange::Exchange;
use crate::tcp::Outbound;

/// A [`Io::timeout_at`] whose deadline passed before its future finished.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimedOut;

pin_project_lite::pin_project! {
    /// [`Compio::timeout_at`]: `future` against `timer`, polled in place. compio's `timeout_at` nests two `async fn`
    /// over its future, each moving it once more: a TCP query's reads and writes ran 14% slower behind them (D182).
    struct Deadline<F, T> {
        #[pin]
        future: F,
        #[pin]
        timer: T,
    }
}

impl<F: Future, T: Future<Output = ()>> Future for Deadline<F, T> {
    type Output = Result<F::Output, TimedOut>;

    #[inline]
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.project();
        if let Poll::Ready(output) = this.future.poll(cx) {
            return Poll::Ready(Ok(output));
        }
        this.timer.poll(cx).map(|()| Err(TimedOut))
    }
}

/// What the pools ask of the runtime. One value per thread of one runtime, cloned into the tasks it spawns.
#[expect(
    async_fn_in_trait,
    reason = "tasks stay on their thread, as compio's do: no caller needs the futures to be `Send`"
)]
pub trait Io: Clone + Debug + 'static {
    /// A UDP socket.
    type Udp: Udp;
    /// A TCP connection.
    type Stream: Stream;
    /// A TCP listener, made by its runtime's owner, as `dedensd` binds before its threads start (D42, D182).
    type Listener: Listener<Stream = Self::Stream>;
    /// A spawned task: dropping it cancels the task.
    type Task: Debug + 'static;

    /// The time now, from the clock all of this `Io`'s timers run on.
    fn now(&self) -> Instant;

    /// The wall clock, Unix seconds, for what is signed with a time (TSIG, RFC 8945 §5.2.3): [`Io::now`] is
    /// monotonic, with no epoch. 0 when the clock reads before 1970.
    fn unix_time(&self) -> u64;

    /// Runs `task` on this thread's runtime until it ends or the returned handle drops.
    fn spawn(&self, task: impl Future<Output = ()> + 'static) -> Self::Task;

    /// Runs `task` on this thread's runtime until it ends: no handle cancels it.
    fn detach(&self, task: impl Future<Output = ()> + 'static);

    /// The output of `future`, or [`TimedOut`] once `deadline` passes first. The one timer: a pause is a timeout
    /// on a future that never ends.
    async fn timeout_at<F: Future>(
        &self,
        deadline: Instant,
        future: F,
    ) -> Result<F::Output, TimedOut>;

    /// Called by `Client` each time it is about to send `exchange`'s query, a try of the exchange: a trace's hook,
    /// nothing in production. The TCP pool's own resend of a query whose connection closed (D27) is not a try and
    /// does not call it.
    #[inline]
    fn sending(&self, exchange: &Exchange) {
        let _ = exchange;
    }

    /// Fills `bytes` with random bytes.
    ///
    /// # Errors
    ///
    /// The system has no randomness to give.
    fn random(&self, bytes: &mut [u8]) -> io::Result<()>;

    /// A UDP socket bound to `addr`.
    ///
    /// # Errors
    ///
    /// The socket cannot be opened or bound.
    async fn udp_bind(&self, addr: SocketAddr) -> io::Result<Self::Udp>;

    /// A TCP connection to `addr`.
    ///
    /// # Errors
    ///
    /// The connection is refused, reset, unreachable, or fails otherwise.
    async fn tcp_connect(&self, addr: SocketAddr) -> io::Result<Self::Stream>;
}

/// A UDP socket.
#[expect(
    async_fn_in_trait,
    reason = "tasks stay on their thread, as compio's do: no caller needs the futures to be `Send`"
)]
pub trait Udp: Debug + 'static {
    /// Its local address.
    ///
    /// # Errors
    ///
    /// The socket is closed.
    fn local_addr(&self) -> io::Result<SocketAddr>;

    /// Connects it to `addr`: from then on it sends there, and receives only from there.
    ///
    /// # Errors
    ///
    /// No route to `addr`.
    async fn connect(&self, addr: SocketAddr) -> io::Result<()>;

    /// Receives one datagram of the connected peer into `buffer`, which keeps what a longer one would not fit.
    async fn recv<B: IoBufMut>(&self, buffer: B) -> BufResult<usize, B>;

    /// Waits until a datagram of the connected peer, or an error, is there for [`Udp::try_recv`]: it holds no
    /// buffer while it waits, so many sockets can share one (D50). It may wake with nothing there.
    ///
    /// # Errors
    ///
    /// The socket cannot be waited on.
    async fn readable(&self) -> io::Result<()>;

    /// Receives one datagram of the connected peer into `buffer` without waiting; what a longer one would not fit
    /// is lost.
    ///
    /// # Errors
    ///
    /// `WouldBlock` when none is there, or the error the socket holds, as `ConnectionRefused` after an ICMP port
    /// unreachable.
    fn try_recv(&self, buffer: &mut [u8]) -> io::Result<usize>;

    /// Sends `buffer` as one datagram to the connected peer.
    async fn send<B: IoBuf>(&self, buffer: B) -> BufResult<usize, B>;

    /// A datagram of [`Udp::recv_multi`].
    type Datagram: Datagram;

    /// The datagrams of every peer, as they come: compio's receives them by one multishot receive on `io_uring`,
    /// into the buffers of the runtime's pool (D49). An empty datagram ends the stream for a moment: the next poll
    /// receives again.
    fn recv_multi(&self) -> impl futures_util::Stream<Item = io::Result<Self::Datagram>>;

    /// Sends `buffer` as one datagram to `peer`.
    async fn send_to<B: IoBuf>(&self, buffer: B, peer: SocketAddr) -> BufResult<usize, B>;

    /// Sends `buffer` as one datagram to `peer` without waiting: one system call, without a turn of the runtime.
    ///
    /// # Errors
    ///
    /// `WouldBlock` when the socket's send buffer is full, or the error of the send.
    fn try_send_to(&self, buffer: &[u8], peer: SocketAddr) -> io::Result<usize>;

    /// Sends each buffer as one datagram to its peer without waiting, in order, and stops at the first that fails:
    /// how many went, from 1 to the number of datagrams (none only when there are none). As many
    /// [`Udp::try_send_to`] by default; one system call on Linux (D236). A wrapper forwards this too, or its sends
    /// cost a system call each.
    ///
    /// # Errors
    ///
    /// The error of the first, as [`Udp::try_send_to`]'s; that of a later one is left for the next call.
    fn try_send_many<'a>(
        &self,
        datagrams: impl Iterator<Item = (&'a [u8], SocketAddr)>,
    ) -> io::Result<usize> {
        let mut sent = 0;
        for (buffer, peer) in datagrams {
            match self.try_send_to(buffer, peer) {
                Ok(_) => sent += 1,
                Err(error) if sent == 0 => return Err(error),
                Err(_) => break,
            }
        }
        Ok(sent)
    }
}

/// A datagram received by [`Udp::recv_multi`]: its buffer goes back to the pool when it drops.
pub trait Datagram {
    /// Its bytes.
    fn data(&self) -> &[u8];

    /// Its sender, if the socket says.
    fn peer(&self) -> Option<SocketAddr>;
}

/// A TCP listener.
#[expect(
    async_fn_in_trait,
    reason = "tasks stay on their thread, as compio's do: no caller needs the futures to be `Send`"
)]
pub trait Listener: Debug + 'static {
    /// The connections it accepts.
    type Stream: Stream;

    /// The next connection, and its peer.
    ///
    /// # Errors
    ///
    /// The OS refuses one, as out of file descriptors.
    async fn accept(&self) -> io::Result<(Self::Stream, SocketAddr)>;
}

/// A TCP connection: split into a reading and a writing half, as compio's is; the writing half is an [`Outbound`],
/// for the server's writer of replies.
pub trait Stream:
    Splittable<
        ReadHalf: AsyncRead + Unpin + 'static,
        WriteHalf: AsyncWrite + Outbound + Unpin + 'static,
    > + 'static
{
    /// Its local address.
    ///
    /// # Errors
    ///
    /// The connection is closed.
    fn local_addr(&self) -> io::Result<SocketAddr>;

    /// Sends small writes without delay (`TCP_NODELAY`) or not.
    ///
    /// # Errors
    ///
    /// The connection is closed.
    fn set_nodelay(&self, nodelay: bool) -> io::Result<()>;
}

/// The production [`Io`]: compio's runtime, timers and sockets, the system's clock and randomness.
#[derive(Debug, Clone, Copy, Default)]
pub struct Compio;

impl Io for Compio {
    type Udp = UdpSocket;
    type Stream = TcpStream;
    type Listener = TcpListener;
    type Task = JoinHandle<()>;

    #[inline]
    fn now(&self) -> Instant {
        Instant::now()
    }

    #[inline]
    fn unix_time(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_secs())
    }

    #[inline]
    fn spawn(&self, task: impl Future<Output = ()> + 'static) -> Self::Task {
        compio::runtime::spawn(task)
    }

    #[inline]
    fn detach(&self, task: impl Future<Output = ()> + 'static) {
        compio::runtime::spawn(task).detach();
    }

    #[inline]
    fn timeout_at<F: Future>(
        &self,
        deadline: Instant,
        future: F,
    ) -> impl Future<Output = Result<F::Output, TimedOut>> {
        Deadline {
            future,
            timer: compio::time::sleep_until(deadline),
        }
    }

    #[inline]
    fn random(&self, bytes: &mut [u8]) -> io::Result<()> {
        getrandom::fill(bytes).map_err(io::Error::other)
    }

    #[inline]
    async fn udp_bind(&self, addr: SocketAddr) -> io::Result<Self::Udp> {
        UdpSocket::bind(addr).await
    }

    #[inline]
    async fn tcp_connect(&self, addr: SocketAddr) -> io::Result<Self::Stream> {
        TcpStream::connect(addr).await
    }
}

impl Udp for UdpSocket {
    #[inline]
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Self::local_addr(self)
    }

    #[inline]
    async fn connect(&self, addr: SocketAddr) -> io::Result<()> {
        Self::connect(self, addr).await
    }

    #[inline]
    async fn recv<B: IoBufMut>(&self, buffer: B) -> BufResult<usize, B> {
        Self::recv(self, buffer).await
    }

    /// Polls the socket once (`IORING_OP_POLL_ADD` on `io_uring`).
    #[inline]
    async fn readable(&self) -> io::Result<()> {
        PollFd::from_shared_fd(self.to_shared_fd())?
            .read_ready()
            .await
    }

    /// One `recv` with `MSG_DONTWAIT`: the socket stays blocking for the runtime's other operations on it.
    #[inline]
    fn try_recv(&self, buffer: &mut [u8]) -> io::Result<usize> {
        let (len, _) = rustix::net::recv(self, buffer, rustix::net::RecvFlags::DONTWAIT)?;
        Ok(len)
    }

    #[inline]
    async fn send<B: IoBuf>(&self, buffer: B) -> BufResult<usize, B> {
        Self::send(self, buffer).await
    }

    type Datagram = RecvFromMultiResult;

    #[inline]
    fn recv_multi(&self) -> impl futures_util::Stream<Item = io::Result<RecvFromMultiResult>> {
        Self::recv_from_multi(self)
    }

    #[inline]
    async fn send_to<B: IoBuf>(&self, buffer: B, peer: SocketAddr) -> BufResult<usize, B> {
        Self::send_to(self, buffer, peer).await
    }

    /// One `sendto` with `MSG_DONTWAIT`, as [`Udp::try_recv`].
    #[inline]
    fn try_send_to(&self, buffer: &[u8], peer: SocketAddr) -> io::Result<usize> {
        Ok(rustix::net::sendto(
            self,
            buffer,
            rustix::net::SendFlags::DONTWAIT,
            &peer,
        )?)
    }

    /// One `sendmmsg` with `MSG_DONTWAIT`, as [`Udp::try_send_to`].
    #[cfg(target_os = "linux")]
    fn try_send_many<'a>(
        &self,
        datagrams: impl Iterator<Item = (&'a [u8], SocketAddr)>,
    ) -> io::Result<usize> {
        use rustix::net::addr::SocketAddrArg;
        use rustix::net::{MMsgHdr, SendAncillaryBuffer};

        let (buffers, peers): (Vec<_>, Vec<_>) = datagrams
            .map(|(buffer, peer)| (io::IoSlice::new(buffer), peer.as_any()))
            .unzip();
        let mut controls: Vec<_> = buffers
            .iter()
            .map(|_| SendAncillaryBuffer::default())
            .collect();
        let mut messages: Vec<_> = peers
            .iter()
            .zip(&buffers)
            .zip(&mut controls)
            .map(|((peer, buffer), control)| {
                MMsgHdr::new_with_addr(peer, std::slice::from_ref(buffer), control)
            })
            .collect();
        Ok(rustix::net::sendmmsg(
            self,
            &mut messages,
            rustix::net::SendFlags::DONTWAIT,
        )?)
    }
}

impl Datagram for RecvFromMultiResult {
    #[inline]
    fn data(&self) -> &[u8] {
        Self::data(self)
    }

    #[inline]
    fn peer(&self) -> Option<SocketAddr> {
        self.addr().and_then(|addr| addr.as_socket())
    }
}

impl Listener for TcpListener {
    type Stream = TcpStream;

    #[inline]
    async fn accept(&self) -> io::Result<(TcpStream, SocketAddr)> {
        Self::accept(self).await
    }
}

impl Stream for TcpStream {
    #[inline]
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Self::local_addr(self)
    }

    #[inline]
    fn set_nodelay(&self, nodelay: bool) -> io::Result<()> {
        Self::set_nodelay(self, nodelay)
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::future::{pending, ready};
    use std::io;
    use std::net::Ipv4Addr;
    use std::rc::Rc;
    use std::time::Duration;

    use compio::buf::{IoBuf, IoBufMut};
    use compio::runtime::Runtime;
    use futures_util::{Stream, StreamExt};

    use super::{BufResult, Compio, Datagram, Instant, Io, SocketAddr, TimedOut, Udp, UdpSocket};

    /// A detached task runs, no handle kept.
    #[test]
    fn a_detached_task_runs() {
        Runtime::new().expect("a runtime").block_on(async {
            let ran = Rc::new(Cell::new(false));
            let flag = Rc::clone(&ran);
            Compio.detach(async move { flag.set(true) });
            compio::time::sleep(Duration::from_millis(1)).await;
            assert!(ran.get());
        });
    }

    /// A datagram of `recv_multi` holds what was sent, and the sender's address.
    #[test]
    fn a_datagram_holds_its_data_and_peer() {
        Runtime::new().expect("a runtime").block_on(async {
            let loopback = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
            let receiver = UdpSocket::bind(loopback).await.expect("a socket");
            let sender = UdpSocket::bind(loopback).await.expect("a socket");
            let to = receiver.local_addr().expect("an address");
            let mut datagrams = std::pin::pin!(Udp::recv_multi(&receiver));
            let BufResult(sent, _) = Udp::send_to(&sender, b"query".to_vec(), to).await;
            sent.expect("sent");
            let datagram = datagrams
                .next()
                .await
                .expect("a datagram")
                .expect("received");
            // The trait's, not compio's own of the same name.
            assert_eq!(Datagram::data(&datagram), b"query");
            assert_eq!(datagram.peer(), sender.local_addr().ok());
        });
    }

    /// Four datagrams to `to`, but the third, to an IPv6 peer, which an IPv4 socket refuses.
    fn datagrams(to: SocketAddr) -> Vec<(&'static [u8], SocketAddr)> {
        let refused = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 1));
        vec![(b"a", to), (b"b", to), (b"no", refused), (b"c", to)]
    }

    /// A loopback socket that forwards everything to a real one but [`Udp::try_send_many`]: the default's.
    #[derive(Debug)]
    struct OneByOne(UdpSocket);

    impl Udp for OneByOne {
        fn local_addr(&self) -> io::Result<SocketAddr> {
            self.0.local_addr()
        }

        async fn connect(&self, addr: SocketAddr) -> io::Result<()> {
            self.0.connect(addr).await
        }

        async fn recv<B: IoBufMut>(&self, buffer: B) -> BufResult<usize, B> {
            self.0.recv(buffer).await
        }

        async fn readable(&self) -> io::Result<()> {
            Udp::readable(&self.0).await
        }

        fn try_recv(&self, buffer: &mut [u8]) -> io::Result<usize> {
            Udp::try_recv(&self.0, buffer)
        }

        async fn send<B: IoBuf>(&self, buffer: B) -> BufResult<usize, B> {
            self.0.send(buffer).await
        }

        type Datagram = <UdpSocket as Udp>::Datagram;

        fn recv_multi(&self) -> impl Stream<Item = io::Result<Self::Datagram>> {
            Udp::recv_multi(&self.0)
        }

        async fn send_to<B: IoBuf>(&self, buffer: B, peer: SocketAddr) -> BufResult<usize, B> {
            Udp::send_to(&self.0, buffer, peer).await
        }

        fn try_send_to(&self, buffer: &[u8], peer: SocketAddr) -> io::Result<usize> {
            Udp::try_send_to(&self.0, buffer, peer)
        }
    }

    /// Sends [`datagrams`] by `sender` in the calls D236 says: each stops at the first failure, whose error the next
    /// call gives. Says what a receiver got.
    async fn send_many_by(sender: &impl Udp, receiver: &UdpSocket) -> Vec<u8> {
        let datagrams = datagrams(receiver.local_addr().expect("an address"));
        let from = |first: usize| sender.try_send_many(datagrams[first..].iter().copied());
        assert_eq!(from(0).expect("sent"), 2);
        assert!(from(2).is_err());
        assert_eq!(from(3).expect("sent"), 1);
        assert_eq!(from(4).expect("none to send"), 0);
        let mut bytes = Vec::new();
        for _ in 0..3 {
            let BufResult(len, buffer) = receiver.recv(vec![0; 8]).await;
            bytes.extend_from_slice(&buffer[..len.expect("received")]);
        }
        bytes
    }

    /// D236: datagrams go out from the first until one fails, by `sendmmsg` on Linux.
    #[test]
    fn sending_many_stops_at_the_first_failure() {
        Runtime::new().expect("a runtime").block_on(async {
            let loopback = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
            let receiver = UdpSocket::bind(loopback).await.expect("a socket");
            let sender = UdpSocket::bind(loopback).await.expect("a socket");
            assert_eq!(send_many_by(&sender, &receiver).await, b"abc");
        });
    }

    /// D236: the default of [`Udp::try_send_many`] stops as `sendmmsg` does.
    #[test]
    fn the_default_sending_many_stops_at_the_first_failure() {
        Runtime::new().expect("a runtime").block_on(async {
            let loopback = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
            let receiver = UdpSocket::bind(loopback).await.expect("a socket");
            let sender = OneByOne(UdpSocket::bind(loopback).await.expect("a socket"));
            assert_eq!(send_many_by(&sender, &receiver).await, b"abc");
        });
    }

    /// A future done by its deadline is its output; one still pending then is [`TimedOut`].
    #[test]
    fn a_timeout_ends_only_a_late_future() {
        Runtime::new().expect("a runtime").block_on(async {
            let deadline = Instant::now() + Duration::from_millis(5);
            assert_eq!(Compio.timeout_at(deadline, ready(1)).await, Ok(1));
            assert_eq!(
                Compio.timeout_at(deadline, pending::<()>()).await,
                Err(TimedOut)
            );
        });
    }
}
