//! The NOTIFY the server sends (RFC 1996, D217): each new serial of a zone, primary or secondary, goes to the
//! servers its `notify_to` lists, and to them alone, as Knot's `notify` and NSD's `notify`; the zone's NS records
//! are not looked at, which BIND does by default. The thread reloading hands the zones of each configuration built
//! to a [`Notifier`], which keeps the serial each was last notified at: the start notifies each zone listing
//! targets (§4.1), as Knot does on loading a zone, and a reload each whose serial changed, by its file, an UPDATE
//! (D216) or a transfer (D215) (§4.2).
//!
//! One thread, `dedensd-notify`, started with the first, sends them: [`IN_FLIGHT`] zones at most at once, each to
//! all its targets together, by `dedens_net::notify`, over UDP, sent again until answered (§3.6). A zone's new
//! serial ends its NOTIFY under way and starts the new one, as NSD does (`notify_disable`, `xfrd-notify.c`): a zone
//! waits once, at its last serial (§4.4). The task is generic over [`Io`], so that the simulator drives its clock
//! (D182).

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::thread;

use dedens_net::io::{Compio, Io};
use dedens_net::notify::{Answered, NotifyError, Retries, notify};
use dedens_proto::{Name, Record};
use dedens_tsig::Key;
use dedens_zone::Zone;
use futures_util::future::{self, AbortHandle, Abortable, Aborted, Either, join_all, select};
use futures_util::stream::{FuturesUnordered, StreamExt as _};

/// The most zones notified at once: 8, each to its targets, up to the 16 of a zone's `notify_to`, together, so at
/// most 128 sockets, NSD's `XFRD_MAX_UDP_NOTIFY` (`xfrd.h`). NSD sends to 16 targets of a zone at most at once
/// (`NOTIFY_CONCURRENT_MAX`, `xfrd-notify.h`), Knot from its `background-workers`, as many as CPUs, and BIND 20 a
/// second (`notify-rate`). The others wait, one place a zone.
pub(crate) const IN_FLIGHT: usize = 8;

/// NOTIFY sent by outcome: `acknowledged`, `notimp` (the target takes none, RFC 1996 §3.12), `unanswered` (no
/// response accepted after the retries) or `failed` (not sent).
const NOTIFICATIONS: &str = "dedensd_authoritative_notifications_total";

/// Describes the metrics of the NOTIFY sent.
pub(crate) fn describe() {
    metrics::describe_counter!(
        NOTIFICATIONS,
        "NOTIFY sent to secondaries, by outcome: acknowledged, notimp, unanswered or failed (D217)."
    );
}

/// A server notified of a zone's changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Target {
    pub(crate) address: SocketAddr,
    /// What signs the NOTIFY (RFC 8945), if any.
    pub(crate) key: Option<Key>,
}

/// A version of a zone and the servers to notify of it.
#[derive(Debug, Clone)]
pub(crate) struct Notification {
    /// The version's SOA, sent with the NOTIFY (§3.7).
    soa: Record<'static>,
    pub(crate) serial: u32,
    pub(crate) targets: Vec<Target>,
}

impl Notification {
    /// `zone`, to notify `targets` of.
    pub(crate) fn new(zone: &Zone, targets: Vec<Target>) -> Self {
        Self {
            soa: zone.soa_record(),
            serial: zone.soa().serial,
            targets,
        }
    }

    pub(crate) fn apex(&self) -> &Name<'static> {
        &self.soa.name
    }
}

/// What the thread reloading keeps of the NOTIFY sent: the serial each zone was last handed to the thread at.
#[derive(Debug, Default)]
pub(crate) struct Notifier {
    sent: BTreeMap<Name<'static>, u32>,
    /// The thread's queue, once started.
    queue: Option<flume::Sender<Notification>>,
}

impl Notifier {
    /// The zones of a configuration built are `notifications`, those with targets and a version: each new, or of
    /// another serial than last notified, goes to the thread, which starts with the first; one that cannot start is
    /// logged, and tried again at the next call. A zone no longer listed is forgotten: listed again, it is notified.
    pub(crate) fn notify(&mut self, notifications: Vec<Notification>) {
        let listed: BTreeSet<_> = notifications.iter().map(Notification::apex).collect();
        self.sent.retain(|apex, _| listed.contains(apex));
        for notification in notifications {
            if self.sent.get(notification.apex()) == Some(&notification.serial) {
                continue;
            }
            let Some(queue) = self.queue() else {
                return;
            };
            let (apex, serial) = (notification.apex().clone(), notification.serial);
            if queue.send(notification).is_ok() {
                self.sent.insert(apex, serial);
            }
        }
    }

    /// The thread's queue, the thread started if it was not; `None`, logged, when it cannot start.
    fn queue(&mut self) -> Option<&flume::Sender<Notification>> {
        if self.queue.is_none() {
            let (queue, received) = flume::unbounded();
            let started = thread::Builder::new()
                .name("dedensd-notify".to_owned())
                .spawn(move || match crate::serve::runtime() {
                    Ok(runtime) => runtime.block_on(run(Compio, received, Retries::default())),
                    Err(error) => tracing::error!(%error, "no NOTIFY sent: no runtime"),
                });
            match started {
                Ok(_) => self.queue = Some(queue),
                Err(error) => tracing::error!(%error, "no NOTIFY sent: no thread"),
            }
        }
        self.queue.as_ref()
    }
}

/// The thread's task: notifies each zone `queue` brings, its targets each sent `retries`, until the queue ends.
async fn run<N: Io>(io: N, queue: flume::Receiver<Notification>, retries: Retries) {
    let mut waiting = BTreeMap::<Name<'static>, Notification>::new();
    let mut under_way = BTreeMap::<Name<'static>, AbortHandle>::new();
    let mut sending = FuturesUnordered::new();
    loop {
        while under_way.len() < IN_FLIGHT
            && let Some((apex, notification)) = waiting.pop_first()
        {
            let (abort, registration) = AbortHandle::new_pair();
            under_way.insert(apex, abort);
            sending.push(Abortable::new(
                zone(&io, notification, retries),
                registration,
            ));
        }
        let sent = async {
            match sending.next().await {
                Some(sent) => sent,
                None => future::pending().await,
            }
        };
        match select(queue.recv_async(), Box::pin(sent)).await {
            Either::Left((Ok(notification), _)) => {
                let apex = notification.apex().clone();
                if let Some(abort) = under_way.remove(&apex) {
                    tracing::debug!(zone = %apex, "notify under way ended by a newer serial");
                    abort.abort();
                }
                waiting.insert(apex, notification);
            }
            Either::Left((Err(_), _)) => return,
            Either::Right((Ok(apex), _)) => {
                under_way.remove(&apex);
            }
            // Out of `under_way` when it was aborted.
            Either::Right((Err(Aborted), _)) => {}
        }
    }
}

/// Notifies the targets of `notification` together, each sent `retries`; the zone's apex.
async fn zone<N: Io>(io: &N, notification: Notification, retries: Retries) -> Name<'static> {
    let Notification {
        soa,
        serial,
        targets,
    } = notification;
    let zone = &soa.name;
    join_all(targets.iter().map(|target| async {
        let address = target.address;
        let answered = notify(io, address, &soa, target.key.as_ref(), retries).await;
        let outcome = match answered {
            Ok(Answered::Acknowledged) => {
                tracing::debug!(%zone, serial, %address, "notified");
                "acknowledged"
            }
            Ok(Answered::NotImplemented) => {
                tracing::info!(%zone, serial, %address, "notify not implemented by the target");
                "notimp"
            }
            Err(error @ NotifyError::Unanswered(_)) => {
                tracing::info!(%zone, serial, %address, %error, "notify unanswered");
                "unanswered"
            }
            Err(error) => {
                let error = format!("{:#}", anyhow::Error::new(error));
                tracing::warn!(%zone, serial, %address, error, "notify not sent");
                "failed"
            }
        };
        metrics::counter!(NOTIFICATIONS, "outcome" => outcome).increment(1);
    }))
    .await;
    soa.name
}

#[cfg(test)]
mod tests {
    use std::net::UdpSocket;
    use std::thread;
    use std::time::{Duration, Instant};

    use dedens_net::io::Compio;
    use dedens_net::notify::Retries;
    use dedens_proto::rdata::RData;
    use dedens_proto::{Message, Name, Record};
    use metrics_util::debugging::{DebugValue, DebuggingRecorder};

    use super::{IN_FLIGHT, NOTIFICATIONS, Notification, Notifier, Target, describe, run};

    /// The zone of RFC 4035 Appendix A at apex `apex` and serial `serial`, to notify `targets` of.
    fn notification(apex: &str, serial: u32, targets: &[&UdpSocket]) -> Notification {
        let path = dedens_testkit::path("zones/rfc4035_appendix_a.zone");
        let zone = crate::zones::stored(&"example.".parse().unwrap(), &path).unwrap();
        let mut soa = zone.soa().clone();
        soa.serial = serial;
        let record = zone.soa_record();
        let targets = (targets.iter())
            .map(|target| Target {
                address: target.local_addr().unwrap(),
                key: None,
            })
            .collect();
        Notification {
            soa: Record::new(
                apex.parse().unwrap(),
                record.class,
                record.ttl,
                &RData::Soa(soa),
            ),
            serial,
            targets,
        }
    }

    /// A target on the loopback address that answers nothing, for 2 s at most per datagram.
    fn silent() -> UdpSocket {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        socket
    }

    /// The zone and serial of the NOTIFY `socket` reads next, `None` past its read timeout.
    fn read(socket: &UdpSocket) -> Option<(Name<'static>, u32)> {
        let mut buf = vec![0; 65535];
        let (len, _) = socket.recv_from(&mut buf).ok()?;
        let message = Message::decode(&buf[..len]).unwrap().message.into_owned();
        let RData::Soa(soa) = message.answer[0].data() else {
            panic!("no SOA");
        };
        Some((message.questions[0].name.clone(), soa.serial))
    }

    /// Runs the thread's task on `retries` while `drive` feeds it, until `drive` returns.
    fn running(retries: Retries, drive: impl FnOnce(flume::Sender<Notification>) + Send + 'static) {
        let (queue, received) = flume::unbounded();
        let driving = thread::spawn(move || drive(queue));
        crate::serve::runtime()
            .unwrap()
            .block_on(run(Compio, received, retries));
        driving.join().unwrap();
    }

    /// RFC 1996 §4.1, §4.2: a zone is handed to the thread new, then at each new serial alone; one no longer listed
    /// is forgotten, and handed again once listed again.
    #[test]
    fn rfc1996_s4_2_a_zone_is_notified_at_each_new_serial() {
        let (queue, received) = flume::unbounded();
        let mut notifier = Notifier {
            queue: Some(queue),
            ..Notifier::default()
        };
        let target = silent();
        let handed = |notifier: &mut Notifier, serials: &[(&str, u32)]| {
            let notifications = (serials.iter())
                .map(|&(apex, serial)| notification(apex, serial, &[&target]))
                .collect();
            notifier.notify(notifications);
            let handed: Vec<_> = received
                .try_iter()
                .map(|n| (n.apex().to_string(), n.serial))
                .collect();
            handed
        };
        let both = [("a.example.", 1), ("b.example.", 1)];
        assert_eq!(
            handed(&mut notifier, &both),
            [("a.example.".to_owned(), 1), ("b.example.".to_owned(), 1)]
        );
        assert_eq!(handed(&mut notifier, &both), []);
        let newer = [("a.example.", 1), ("b.example.", 2)];
        assert_eq!(
            handed(&mut notifier, &newer),
            [("b.example.".to_owned(), 2)]
        );
        assert_eq!(handed(&mut notifier, &newer[..1]), []);
        assert_eq!(
            handed(&mut notifier, &newer),
            [("b.example.".to_owned(), 2)]
        );
    }

    /// RFC 1996 §3.6, §3.12: each target of a zone is notified, a NOTIFY answered acknowledged and one unanswered
    /// past its sends counted as such.
    #[test]
    fn rfc1996_s3_6_the_targets_are_notified_and_counted() {
        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        let retries = Retries {
            wait: Duration::from_millis(100),
            sends: 2,
        };
        let (answering, unanswered) = (silent(), silent());
        let answer = answering.try_clone().unwrap();
        thread::spawn(move || {
            let mut buf = vec![0; 65535];
            while let Ok((len, from)) = answer.recv_from(&mut buf) {
                // The request, its QR bit set, is a response NSD would send but for its answer section.
                buf[2] |= 0x80;
                answer.send_to(&buf[..len], from).unwrap();
            }
        });
        let both = notification("example.", 1, &[&answering, &unanswered]);
        metrics::with_local_recorder(&recorder, || {
            describe();
            running(retries, move |queue| {
                queue.send(both).unwrap();
                // The two sends to the target that answers none, and their wait.
                assert_eq!(read(&unanswered), Some(("example.".parse().unwrap(), 1)));
                assert_eq!(read(&unanswered), Some(("example.".parse().unwrap(), 1)));
                thread::sleep(Duration::from_millis(500));
            });
        });
        let mut counted: Vec<_> = (snapshotter.snapshot().into_vec().into_iter())
            .map(|(key, _, description, value)| {
                let labels: Vec<_> = key.key().labels().map(|l| l.value().to_owned()).collect();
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
        let metric = |label: &str| (NOTIFICATIONS.to_owned(), vec![label.to_owned()], true, 1);
        assert_eq!(counted, [metric("acknowledged"), metric("unanswered")]);
    }

    /// RFC 1996 §4.4: a zone's newer serial ends the NOTIFY of the one before, never sent again after it.
    #[test]
    fn rfc1996_s4_4_a_newer_serial_ends_the_notify_under_way() {
        let retries = Retries {
            wait: Duration::from_millis(50),
            sends: 100,
        };
        let target = silent();
        running(retries, move |queue| {
            let apex: Name<'static> = "example.".parse().unwrap();
            queue.send(notification("example.", 1, &[&target])).unwrap();
            assert_eq!(read(&target), Some((apex.clone(), 1)));
            queue.send(notification("example.", 2, &[&target])).unwrap();
            while read(&target) == Some((apex.clone(), 1)) {}
            let after: Vec<_> = (0..5).map(|_| read(&target)).collect();
            assert!(
                after.iter().all(|read| *read == Some((apex.clone(), 2))),
                "{after:?}"
            );
        });
    }

    /// D217: [`IN_FLIGHT`] zones are notified at once, the others wait for one to end.
    #[test]
    fn at_most_in_flight_zones_are_notified_at_once() {
        let retries = Retries {
            wait: Duration::from_secs(1),
            sends: 1,
        };
        let target = silent();
        running(retries, move |queue| {
            for zone in 0..=IN_FLIGHT {
                queue
                    .send(notification(&format!("z{zone}.example."), 1, &[&target]))
                    .unwrap();
            }
            let start = Instant::now();
            let first: Vec<_> = (0..IN_FLIGHT).map(|_| read(&target).unwrap()).collect();
            assert!(
                start.elapsed() < Duration::from_millis(900),
                "{:?}",
                start.elapsed()
            );
            let last = read(&target).unwrap();
            assert!(
                start.elapsed() >= Duration::from_millis(900),
                "{:?}",
                start.elapsed()
            );
            assert!(!first.contains(&last));
        });
    }
}
