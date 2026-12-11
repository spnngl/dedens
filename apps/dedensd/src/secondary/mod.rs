//! The secondary zones of the `authoritative` stage (D215): each transferred from its primaries, refreshed, retried
//! and expired by the timers of its SOA (RFC 1034 §4.3.5), kept across restarts in `state_dir/zones/` ([`disk`]).
//!
//! One thread, `dedensd-secondaries`, owns them all: their files, their timers and their transfers, run together on
//! its runtime, at most [`IN_FLIGHT`] at once. It learns the zones from the thread reloading, after each
//! configuration built ([`Secondaries::configure`]), and gives it back each new version, or the end of one at its
//! expire ([`Wake::Zone`]): that thread builds the pipeline again, which serves it. A zone without a version is
//! answered SERVFAIL (`Authoritative::with_unavailable`). The files of the zones of the start configuration are read
//! before it, by [`Restored::read`], so that the first query is answered from them; the thread takes the zones read.
//! The task is generic over [`Io`], so that the simulator drives its clock (D182).
//!
//! A NOTIFY the pipeline took ([`Notifies`], D217) makes the zone due now, and its primary of the NOTIFY's address the
//! first asked (RFC 1996 §3.11); one during a refresh, due again once it ends (§4.4), as NSD does
//! (`xfrd_handle_notify_and_start_xfr`). A refresh asks each primary in order for its SOA, then transfers from the
//! first that answers when its serial is ahead of ours (RFC 1982): IXFR from ours, AXFR without one, `dedens_net::transfer` falling back from one to the
//! other (D210). A primary whose serial is behind ours is not followed: the version stays and its expire runs on,
//! as Knot does (`finalize_timers_noexpire`, `src/knot/events/handlers/refresh.c`). A transfer is checked as a zone
//! file is (D204): its warnings are logged, an error refuses it and the last version stays.

pub(crate) mod disk;
pub(crate) mod simulated;
mod timers;

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::ops::RangeFrom;
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::sync::{Arc, mpsc};
use std::time::Duration;
use std::{future, mem, thread};

use dedens_net::io::{Compio, Io};
use dedens_net::transfer::{self, Limits, Transfer, TransferError};
use dedens_proto::{Name, Serial};
use dedens_server::Notified;
use dedens_tsig::Key;
use dedens_zone::{Changeset, Loaded, Report, Zone};
use futures_util::FutureExt as _;
use futures_util::future::{AbortHandle, AbortRegistration, Abortable, Aborted, Either, select};
use futures_util::stream::{FuturesUnordered, StreamExt as _};

use self::disk::{Disk, Kept};
use self::timers::{Intervals, bootstrap_at};
use crate::rollover::Wake;

/// The most refreshes under way at once, the secondaries' together: 8. A refresh holds a TCP connection and, for an
/// AXFR, the zone it builds, up to [`Limits::default`]'s bounds (D210): this bounds the memory a burst of them takes,
/// at the start of a server with many zones. Knot runs them on its `background-workers`, as many as CPUs; NSD keeps
/// up to `xfrd-tcp-max`, 128, connections open (`options.c`); BIND `transfers-in`, 10.
const IN_FLIGHT: usize = 8;

/// Refreshes by result: `full` or `incremental` (a new version), `uptodate`, `behind` (the primary's serial is
/// behind ours), `refused` (the transfer did not check), or `failed` (no primary answered).
const REFRESHES: &str = "dedensd_authoritative_refreshes_total";
/// Versions dropped at their expire.
const EXPIRED: &str = "dedensd_authoritative_expired_total";

/// Describes the metrics of the secondary zones.
pub(crate) fn describe() {
    metrics::describe_counter!(
        REFRESHES,
        "Refreshes of the secondary zones, by result: full, incremental, uptodate, behind, refused or failed (D215)."
    );
    metrics::describe_counter!(
        EXPIRED,
        "Secondary zones dropped at their SOA expire, answered SERVFAIL until transferred again (D215)."
    );
}

/// A secondary zone, as configured.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Secondary {
    pub(crate) apex: Name<'static>,
    /// Asked in order.
    pub(crate) primaries: Vec<Primary>,
}

/// A primary of a secondary zone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Primary {
    pub(crate) address: SocketAddr,
    /// What signs the queries (RFC 8945), if any.
    pub(crate) key: Option<Key>,
}

/// Where the secondaries' task sends its [`Wake::Zone`]: the reloading thread's channel in the process, the task
/// serving the zones in the simulator (D219).
pub(crate) trait Wakes {
    /// Sends `wake`; dropped when nothing takes it any more.
    fn wake(&self, wake: Wake);
}

impl Wakes for mpsc::Sender<Wake> {
    fn wake(&self, wake: Wake) {
        let _ = self.send(wake);
    }
}

impl Wakes for flume::Sender<Wake> {
    fn wake(&self, wake: Wake) {
        let _ = self.send(wake);
    }
}

/// What the secondaries' thread is asked.
#[derive(Debug)]
pub(crate) enum Command {
    /// The secondary zones are now these.
    Configure(Vec<Secondary>),
}

/// The most NOTIFY requests waiting for the secondaries' thread: 10 000, one for each zone a configuration holds
/// (`MAX_ZONES`), which a primary reloading them all sends at once; past it one is dropped, and its zone refreshed
/// at its timer. The thread takes each in a map lookup, but none while it reads the files of new zones (a second for
/// the root's, D215). Knot and NSD queue none: Knot schedules the zone's refresh at once (`notify_process_query`),
/// NSD hands it to `xfrd` through its IPC buffers.
const MAX_NOTIFIED: usize = 10_000;

/// Where the serving threads hand the NOTIFY requests the pipeline took (D217), for the secondaries' thread: one
/// channel for the life of the process, which the thread drains once started; those waiting before are of zones
/// it reads at its start anyway.
#[derive(Debug)]
pub(crate) struct Notifies {
    sender: flume::Sender<Notified>,
    receiver: flume::Receiver<Notified>,
}

impl Default for Notifies {
    fn default() -> Self {
        let (sender, receiver) = flume::bounded(MAX_NOTIFIED);
        Self { sender, receiver }
    }
}

impl Notifies {
    /// Hands `notified` to the secondaries' thread; dropped past [`MAX_NOTIFIED`] waiting.
    pub(crate) fn hand(&self, notified: Notified) {
        if let Err(flume::TrySendError::Full(notified)) = self.sender.try_send(notified) {
            tracing::debug!(zone = %notified.apex(), "too many NOTIFY waiting: dropped");
        }
    }
}

/// The secondary zones of a start configuration, read from their files before the listeners start (D215): the
/// versions kept, which the first pipeline serves, and the zones as the thread holds them, which it takes at its start
/// so that no file is read twice. Empty when no zone is read at the start.
#[derive(Debug, Default)]
pub(crate) struct Restored(BTreeMap<Name<'static>, Held>);

impl Restored {
    /// The zones of `secondaries` read from their files in `state_dir`, as the thread reads a new zone: a version
    /// past its expire, a file that does not read, or none, leaves the zone without one.
    pub(crate) fn read<N: Io>(io: &N, secondaries: &[Secondary], state_dir: &Path) -> Self {
        let held = (secondaries.iter())
            .map(|Secondary { apex, primaries }| {
                let now = (io.unix_time(), draw(io));
                (apex.clone(), adopt(apex, primaries.clone(), state_dir, now))
            })
            .collect();
        Self(held)
    }

    /// The versions read, by apex.
    pub(crate) fn versions(&self) -> impl Iterator<Item = (&Name<'static>, &Arc<Zone>)> {
        (self.0.iter()).filter_map(|(apex, zone)| Some((apex, &zone.version.as_ref()?.0)))
    }
}

/// The secondaries' thread, started with the first secondary zone configured.
#[derive(Debug)]
pub(crate) struct Secondaries {
    /// The `state_dir` of the zones' files: that of the configuration until the thread starts, then its own.
    state_dir: PathBuf,
    /// The `state_dir` last warned of, once the thread runs: a reload that keeps the same one warns once.
    warned: Option<PathBuf>,
    /// Where new versions go.
    wakes: mpsc::Sender<Wake>,
    /// The NOTIFY requests the thread takes.
    notified: flume::Receiver<Notified>,
    /// The zones read before the thread, which it takes when it starts.
    restored: Restored,
    /// The thread's commands, once started.
    commands: Option<flume::Sender<Command>>,
    /// The zones the thread was last told: a reload that changes none costs it nothing, where each transfer of a
    /// zone of a primary of the configuration rebuilds the pipeline (O(zones), D215).
    told: Vec<Secondary>,
}

impl Secondaries {
    /// The thread of the secondary zones kept in `state_dir`, giving its versions to `wakes` and taking the NOTIFY
    /// requests of `notifies`; not started yet.
    pub(crate) fn new(state_dir: &Path, wakes: mpsc::Sender<Wake>, notifies: &Notifies) -> Self {
        Self {
            state_dir: state_dir.to_path_buf(),
            warned: None,
            wakes,
            notified: notifies.receiver.clone(),
            restored: Restored::default(),
            commands: None,
            told: Vec::new(),
        }
    }

    /// The thread of `self` started with `restored`, the zones read before it.
    pub(crate) fn with_restored(self, restored: Restored) -> Self {
        Self { restored, ..self }
    }

    /// The secondary zones are now `secondaries`, of a configuration whose `state_dir` is `state_dir`: those new to
    /// the thread are read from their files, those no longer there dropped. The thread starts with the first, on
    /// the `state_dir` of this call; one that cannot start is logged, and tried again at the next call. Once it
    /// runs, the files stay in the `state_dir` of the start, and each other one a call brings is warned of, once.
    pub(crate) fn configure(&mut self, state_dir: &Path, secondaries: Vec<Secondary>) {
        if self.commands.is_none() {
            self.state_dir = state_dir.to_path_buf();
        } else if state_dir != self.state_dir && self.warned.as_deref() != Some(state_dir) {
            tracing::warn!(
                state_dir = %state_dir.display(),
                "changes to `state_dir` take a restart for the secondary zones"
            );
            self.warned = Some(state_dir.to_path_buf());
        }
        if self.commands.is_none() && !secondaries.is_empty() {
            let (commands, received) = flume::unbounded();
            let (state_dir, wakes) = (self.state_dir.clone(), self.wakes.clone());
            let notified = self.notified.clone();
            let restored = mem::take(&mut self.restored);
            let started = thread::Builder::new()
                .name("dedensd-secondaries".to_owned())
                .spawn(move || match crate::serve::runtime() {
                    Ok(runtime) => {
                        let commands = (received, notified);
                        runtime.block_on(run(Compio, (state_dir, restored), commands, wakes));
                    }
                    Err(error) => tracing::error!(%error, "secondary zones not served: no runtime"),
                });
            match started {
                Ok(_) => self.commands = Some(commands),
                Err(error) => tracing::error!(%error, "secondary zones not served: no thread"),
            }
        }
        if let Some(commands) = &self.commands
            && self.told != secondaries
            && commands
                .send(Command::Configure(secondaries.clone()))
                .is_ok()
        {
            self.told = secondaries;
        }
    }
}

/// The directory of the zones' files in `state_dir`, which the process drops privileges to write whatever the
/// zones (D122): one for every kind of zone that keeps files, `<zone>/` in it per zone ([`zone_dir`]).
pub(crate) fn dir(state_dir: &Path) -> PathBuf {
    state_dir.join("zones")
}

/// The directory of the files of the zone of `apex` in `state_dir`: one layout for every zone that keeps files. A
/// directory holds either a secondary's text, journal and timers (D215), known by its `timers`, or an updated
/// primary's; a zone may change from one to the other between runs, so what reads a directory checks whose it is.
pub(crate) fn zone_dir(state_dir: &Path, apex: &Name<'_>) -> PathBuf {
    disk::dir_of(&dir(state_dir), apex)
}

/// A secondary zone, as the thread holds it.
#[derive(Debug)]
struct Held {
    primaries: Vec<Primary>,
    /// The version served and its timers; `None` before the first transfer and after an expire.
    version: Option<(Arc<Zone>, Kept)>,
    disk: Disk,
    /// When it is refreshed next, Unix seconds.
    next: u64,
    /// The tries that failed in a row while it has no version.
    tries: u32,
    /// The refresh under way, if any.
    refreshing: Option<Refreshing>,
    /// The address of the last NOTIFY not yet followed by the start of a refresh.
    notified: Option<IpAddr>,
}

impl Held {
    /// A NOTIFY from `from` at `now` (RFC 1996 §3.11): due now, or once the refresh under way ends (§4.4), its
    /// primary of address `from` asked first.
    fn notified(&mut self, from: IpAddr, now: u64) {
        self.notified = Some(from);
        if self.refreshing.is_none() {
            self.next = self.next.min(now);
        }
    }
}

/// A refresh under way: its number, as the result of another is dropped; aborted when dropped, so that a zone
/// dropped by a configuration frees its slot of [`IN_FLIGHT`] at once, not at the end of its transfer (up to
/// D210's two hours).
#[derive(Debug)]
struct Refreshing {
    number: u64,
    abort: AbortHandle,
}

impl Drop for Refreshing {
    fn drop(&mut self) {
        self.abort.abort();
    }
}

/// A refresh to start: the zone's apex and primaries, our serial, the refresh's number, and what aborts it.
struct Start {
    apex: Name<'static>,
    primaries: Vec<Primary>,
    ours: Option<Serial>,
    number: u64,
    registration: AbortRegistration,
}

/// The refreshes of the zones of `held` due at `now` to start, at most `room`, the zone whose refresh has waited the
/// longest first (at a start every zone is due, and those that waited for a retry go before the new), each zone
/// marked under way with the next of `numbers`.
fn start(
    held: &mut BTreeMap<Name<'static>, Held>,
    now: u64,
    room: usize,
    numbers: &mut RangeFrom<u64>,
) -> Vec<Start> {
    let mut due: Vec<_> = (held.iter_mut())
        .filter(|(_, zone)| zone.refreshing.is_none() && zone.next <= now)
        .collect();
    due.sort_by_key(|(_, zone)| zone.next);
    (due.into_iter().take(room))
        .map(|(apex, zone)| {
            let number = numbers.next().unwrap_or_default();
            let (abort, registration) = AbortHandle::new_pair();
            zone.refreshing = Some(Refreshing { number, abort });
            let ours =
                (zone.version.as_ref()).map(|(version, _)| Serial::new(version.soa().serial));
            let mut primaries = zone.primaries.clone();
            if let Some(from) = zone.notified.take() {
                primaries.sort_by_key(|primary| primary.address.ip() != from);
            }
            Start {
                apex: apex.clone(),
                primaries,
                ours,
                number,
                registration,
            }
        })
        .collect()
}

/// When the task has something to do next, Unix seconds: refresh a zone or expire its version. Refreshes do not
/// count when no more can start, `in_flight` being under way: one ending wakes the task.
fn soonest(held: &BTreeMap<Name<'static>, Held>, in_flight: usize) -> Option<u64> {
    let room = in_flight < IN_FLIGHT;
    let next = |zone: &Held| (room && zone.refreshing.is_none()).then_some(zone.next);
    let expires = |zone: &Held| zone.version.as_ref().map(|(_, kept)| kept.expires);
    (held.values())
        .flat_map(|zone| next(zone).into_iter().chain(expires(zone)))
        .min()
}

/// What wakes the secondaries' task.
#[derive(Debug)]
enum Event {
    /// A command; `None` once the sender dropped.
    Command(Option<Command>),
    Notified(Notified),
    Refreshed(Refreshed),
    /// A timer: the top of the loop does what is due.
    Due,
}

/// The result of a refresh.
#[derive(Debug)]
struct Refreshed {
    apex: Name<'static>,
    number: u64,
    outcome: Outcome,
}

/// What a refresh found.
#[derive(Debug)]
enum Outcome {
    /// A new version, from `primary`.
    Transferred {
        transfer: Transfer,
        primary: SocketAddr,
    },
    /// The primary's serial is ours.
    UpToDate,
    /// The primary's serial is behind ours, which NSD ignores too (`xfrd.c`, `compare_serial` of `util.c` under
    /// 0), or 2³¹ away (RFC 1982 §3.2, undefined): not followed. Knot (`serial_is_current`) and NSD
    /// (`compare_serial` over 0) take the latter as ahead and transfer, which D210 refuses as going round the serial
    /// space; here it stops before.
    Behind { primary: SocketAddr, serial: Serial },
    /// No primary answered.
    Failed,
}

/// The secondaries' task: the zones `restored` and those of the commands received, refreshed as the NOTIFY requests
/// `notified` ask too, their files in `state_dir`, their versions sent to `wakes`. Ends when the commands' sender
/// drops.
pub(crate) async fn run<N: Io>(
    io: N,
    (state_dir, restored): (PathBuf, Restored),
    (commands, notified): (flume::Receiver<Command>, flume::Receiver<Notified>),
    wakes: impl Wakes,
) {
    let mut held = restored.0;
    let mut refreshing = FuturesUnordered::new();
    let mut numbers = 0_u64..;
    loop {
        let now = io.unix_time();
        expire(&mut held, now, &wakes);
        let room = IN_FLIGHT.saturating_sub(refreshing.len());
        for started in start(&mut held, now, room, &mut numbers) {
            let Start {
                apex,
                primaries,
                ours,
                number,
                registration,
            } = started;
            let refresh = refresh(&io, apex, primaries, ours, number);
            refreshing.push(Abortable::new(refresh, registration));
        }
        let soonest = soonest(&held, refreshing.len());
        let event = {
            let command = pin!(async {
                match select(commands.recv_async(), notified.recv_async()).await {
                    Either::Left((command, _)) => Event::Command(command.ok()),
                    Either::Right((Ok(notified), _)) => Event::Notified(notified),
                    // Gone with the process's `Current`: the commands' end comes next.
                    Either::Right((Err(_), command)) => Event::Command(command.await.ok()),
                }
            });
            let refreshed = pin!(async {
                match refreshing.next().await {
                    Some(Ok(refreshed)) => Event::Refreshed(refreshed),
                    // The slot is free: the top of the loop starts another.
                    Some(Err(Aborted)) => Event::Due,
                    None => future::pending().await,
                }
            });
            let either = select(command, refreshed).map(|either| match either {
                Either::Left((event, _)) | Either::Right((event, _)) => event,
            });
            let deadline = soonest
                .and_then(|at| (io.now()).checked_add(Duration::from_secs(at.saturating_sub(now))));
            match deadline {
                Some(deadline) => io.timeout_at(deadline, either).await.unwrap_or(Event::Due),
                None => either.await,
            }
        };
        match event {
            Event::Due => {}
            Event::Command(Some(Command::Configure(secondaries))) => {
                held = configure(held, secondaries, &state_dir, (&io, &wakes));
            }
            Event::Notified(notified) => {
                if let Some(zone) = held.get_mut(notified.apex()) {
                    tracing::debug!(zone = %notified.apex(), from = %notified.from(), "notify");
                    zone.notified(notified.from(), io.unix_time());
                }
            }
            Event::Command(None) => return,
            Event::Refreshed(refreshed) => {
                let Some(zone) = (held.get_mut(&refreshed.apex)).filter(|zone| {
                    (zone.refreshing.as_ref())
                        .is_some_and(|under_way| under_way.number == refreshed.number)
                }) else {
                    continue;
                };
                zone.refreshing = None;
                let (now, draw) = (io.unix_time(), draw(&io));
                if let Some(version) =
                    refreshed_zone(&refreshed.apex, zone, refreshed.outcome, (now, draw))
                {
                    wakes.wake(Wake::Zone(refreshed.apex, Some(version)));
                }
            }
        }
    }
}

/// `held` with the zones of `secondaries`: each kept, with its primaries now; new ones read from their files in
/// `state_dir`, a version found sent to `wakes`; the others dropped, their refresh under way with them (aborted) and
/// their files left, logged: the directory is shared with other kinds of zone ([`zone_dir`]), so none is deleted.
///
/// Synchronous on the thread, which no refresh runs through meanwhile: a new zone's text is read, parsed and its
/// journal replayed here (the root's, 1 s, D215).
fn configure<N: Io>(
    mut held: BTreeMap<Name<'static>, Held>,
    secondaries: Vec<Secondary>,
    state_dir: &Path,
    (io, wakes): (&N, &impl Wakes),
) -> BTreeMap<Name<'static>, Held> {
    let kept = secondaries
        .into_iter()
        .map(|Secondary { apex, primaries }| {
            let zone = if let Some(zone) = held.remove(&apex) {
                Held { primaries, ..zone }
            } else {
                let zone = adopt(&apex, primaries, state_dir, (io.unix_time(), draw(io)));
                if let Some((version, _)) = &zone.version {
                    wakes.wake(Wake::Zone(apex.clone(), Some(Arc::clone(version))));
                }
                zone
            };
            (apex, zone)
        })
        .collect();
    for apex in held.keys() {
        let dir = zone_dir(state_dir, apex);
        if dir.exists() {
            tracing::info!(zone = %apex, dir = %dir.display(), "secondary zone removed, its files are left in place");
        }
    }
    kept
}

/// The zone of `apex`, new to the thread, with the version kept in its files below `state_dir`, unless expired at
/// `now`; refreshed when its SOA says, at once without a version.
fn adopt(
    apex: &Name<'static>,
    primaries: Vec<Primary>,
    state_dir: &Path,
    (now, draw): (u64, u64),
) -> Held {
    let mut disk = Disk::new(zone_dir(state_dir, apex));
    let version = match disk.load(apex) {
        Ok(Some((zone, kept))) if kept.expires > now => {
            tracing::info!(zone = %apex, serial = zone.soa().serial, records = zone.record_count(), "secondary zone read from disk");
            Some((Arc::new(zone), kept))
        }
        Ok(Some(_)) => {
            tracing::warn!(zone = %apex, "secondary zone on disk expired, transferring it again");
            None
        }
        Ok(None) => None,
        Err(error) => {
            tracing::warn!(zone = %apex, error = format!("{error:#}"), "secondary zone on disk not read, transferring it again");
            None
        }
    };
    let next = version.as_ref().map_or(now, |(zone, kept)| {
        Intervals::of(zone.soa())
            .refresh_at(kept.refreshed, draw)
            .min(kept.expires)
    });
    Held {
        primaries,
        version,
        disk,
        next,
        tries: 0,
        refreshing: None,
        notified: None,
    }
}

/// Drops the versions of `held` expired at `now` (RFC 1034 §4.3.5), each sent to `wakes` as `None`, and the zone made
/// due at once with its tries counted from none: the bootstrap, as Knot (`zone_perform_expire`,
/// `src/knot/zone/zone.c`) and NSD (state `xfrd_zone_expired`, `xfrd_set_timer_retry`) refresh a zone that expired.
fn expire(held: &mut BTreeMap<Name<'static>, Held>, now: u64, wakes: &impl Wakes) {
    for (apex, zone) in held {
        if zone
            .version
            .as_ref()
            .is_some_and(|(_, kept)| kept.expires <= now)
        {
            zone.version = None;
            (zone.next, zone.tries) = (now, 0);
            metrics::counter!(EXPIRED).increment(1);
            tracing::error!(zone = %apex, "secondary zone expired, answered SERVFAIL until transferred again");
            wakes.wake(Wake::Zone(apex.clone(), None));
        }
    }
}

/// Refreshes `apex`, at `ours` or without a version, from the first of `primaries` that answers.
async fn refresh<N: Io>(
    io: &N,
    apex: Name<'static>,
    primaries: Vec<Primary>,
    ours: Option<Serial>,
    number: u64,
) -> Refreshed {
    let limits = Limits::default();
    let mut outcome = Outcome::Failed;
    for Primary { address, key } in &primaries {
        let tried = async {
            let soa = transfer::soa(io, *address, &apex, key.as_ref()).await?;
            let theirs = Serial::new(soa.serial);
            match ours.map(|ours| theirs.partial_cmp(&ours)) {
                Some(Some(Ordering::Equal)) => return Ok(Outcome::UpToDate),
                Some(Some(Ordering::Less) | None) => {
                    return Ok(Outcome::Behind {
                        primary: *address,
                        serial: theirs,
                    });
                }
                Some(Some(Ordering::Greater)) | None => {}
            }
            let transfer =
                transfer::transfer(io, *address, &apex, ours, key.as_ref(), &limits).await?;
            Ok::<_, TransferError>(Outcome::Transferred {
                transfer,
                primary: *address,
            })
        };
        match tried.await {
            Ok(found) => {
                outcome = found;
                break;
            }
            Err(error) => {
                let error = format!("{:#}", anyhow::Error::new(error));
                tracing::warn!(zone = %apex, primary = %address, error, "secondary zone refresh failed");
            }
        }
    }
    Refreshed {
        apex,
        number,
        outcome,
    }
}

/// A random number from `io`, for a timer's jitter; 0 without one, which only takes the jitter away.
fn draw<N: Io>(io: &N) -> u64 {
    let mut bytes = [0; 8];
    io.random(&mut bytes)
        .map_or(0, |()| u64::from_ne_bytes(bytes))
}

/// The version `transfer` makes of `current`, `apex`'s version if any, from `primary`, with the changesets that make
/// it when incremental; `Err` when it is refused, logged.
fn transferred(
    apex: &Name<'static>,
    current: Option<&Zone>,
    transfer: Transfer,
    primary: SocketAddr,
) -> Result<(Zone, Option<Vec<Changeset>>), ()> {
    let warned = |report: &Report| {
        if !report.warnings.is_empty() {
            tracing::warn!(zone = %apex, %primary, %report, "secondary zone transferred with warnings");
        }
    };
    let (zone, changesets) = match (transfer, current) {
        (Transfer::Full(loaded), _) => {
            warned(&loaded.report);
            (loaded.zone, None)
        }
        (Transfer::Incremental(changesets), Some(current)) => {
            let mut zone = None::<Zone>;
            for changeset in &changesets {
                let from = zone.as_ref().unwrap_or(current);
                match from.splice(changeset, &dedens_zone::Limits::default()) {
                    Ok(Loaded { zone: next, report }) => {
                        warned(&report);
                        zone = Some(next);
                    }
                    Err(report) => {
                        tracing::error!(zone = %apex, %primary, %report, "secondary zone transfer refused, serving the last version");
                        return Err(());
                    }
                }
            }
            (zone.ok_or(())?, Some(changesets))
        }
        // `dedens_net::transfer` answers incremental from a serial only, and up to date only with one: the
        // primary's serial went back between its SOA and its transfer, asked again at the retry.
        (Transfer::Incremental(_), None) | (Transfer::UpToDate, _) => return Err(()),
    };
    let kind = if changesets.is_some() {
        "incremental"
    } else {
        "full"
    };
    tracing::info!(zone = %apex, %primary, serial = zone.soa().serial, records = zone.record_count(), kind, "secondary zone transferred");
    Ok((zone, changesets))
}

/// Takes `outcome`, the end of a refresh of `zone` at `now` (Unix seconds), `draw` a random number for the
/// jitter: the version transferred, kept on disk, and when the zone is refreshed next. A primary that answered
/// sets the refresh, a failure the retry, both from the SOA of the version (RFC 1034 §4.3.5) and none later than the
/// version's expire, where the zone is refreshed again as it expires (Knot `zone_perform_expire`; NSD
/// `xfrd_set_timer_refresh` and `xfrd_set_timer_retry`, "whichever is earlier"); without a version, tries come
/// sooner ([`bootstrap_at`]). Up to date, the expire starts again; behind, it runs on.
fn refreshed_zone(
    apex: &Name<'static>,
    zone: &mut Held,
    outcome: Outcome,
    (now, draw): (u64, u64),
) -> Option<Arc<Zone>> {
    let (result, answered, new) = match outcome {
        Outcome::Transferred { transfer, primary } => {
            let current = zone.version.as_ref().map(|(version, _)| &**version);
            match transferred(apex, current, transfer, primary) {
                Ok((version, changesets)) => {
                    let version = Arc::new(version);
                    let kept = Kept {
                        refreshed: now,
                        expires: Intervals::of(version.soa()).expire_at(now),
                    };
                    zone.version = Some((Arc::clone(&version), kept));
                    zone.tries = 0;
                    let stored = match &changesets {
                        Some(changesets) => zone.disk.incremental(changesets, &version, kept),
                        None => zone.disk.full(&version, kept),
                    };
                    if let Err(error) = stored {
                        let error = format!("{error:#}");
                        tracing::error!(zone = %apex, error, "secondary zone not kept on disk");
                    }
                    let result = if changesets.is_some() {
                        "incremental"
                    } else {
                        "full"
                    };
                    (result, true, Some(version))
                }
                Err(()) => ("refused", false, None),
            }
        }
        Outcome::UpToDate => {
            if let Some((version, kept)) = &mut zone.version {
                *kept = Kept {
                    refreshed: now,
                    expires: Intervals::of(version.soa()).expire_at(now),
                };
                if let Err(error) = zone.disk.timers(*kept) {
                    let error = format!("{error:#}");
                    tracing::error!(zone = %apex, error, "secondary zone timers not kept on disk");
                }
                tracing::debug!(zone = %apex, serial = version.soa().serial, "secondary zone up to date");
            }
            ("uptodate", true, None)
        }
        Outcome::Behind { primary, serial } => {
            let ours = zone
                .version
                .as_ref()
                .map(|(version, _)| version.soa().serial);
            tracing::warn!(zone = %apex, %primary, serial = serial.get(), ours, "primary serial behind ours, not followed");
            ("behind", true, None)
        }
        Outcome::Failed => ("failed", false, None),
    };
    metrics::counter!(REFRESHES, "result" => result).increment(1);
    zone.next = if let Some((version, kept)) = &zone.version {
        let intervals = Intervals::of(version.soa());
        let at = if answered {
            intervals.refresh_at(now, draw)
        } else {
            intervals.retry_at(now, draw)
        };
        at.min(kept.expires)
    } else {
        zone.tries = zone.tries.saturating_add(1);
        bootstrap_at(now, zone.tries, draw)
    };
    // A NOTIFY during the refresh may tell of a version newer than the one it found (RFC 1996 §4.4).
    if zone.notified.is_some() {
        zone.next = now;
    }
    new
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr};
    use std::path::Path;
    use std::sync::{Arc, mpsc};

    use dedens_proto::{Name, Serial};
    use futures_util::future::AbortHandle;

    use super::disk::{Disk, Kept};
    use super::timers::bootstrap_at;
    use super::{
        BTreeMap, Held, IN_FLIGHT, Notifies, Outcome, Primary, Refreshing, Restored, Secondaries,
        Secondary, expire, refreshed_zone, soonest, start,
    };
    use crate::rollover::Wake;

    /// The apex of the zone of RFC 4035 Appendix A.
    fn apex() -> Name<'static> {
        "example.".parse().unwrap()
    }

    /// The zone of RFC 4035 Appendix A, its SOA timers 3600 (refresh), 300 (retry) and 3 600 000 (expire), refreshed
    /// at 0, its files in `dir`, a refresh under way.
    fn held(dir: &Path) -> Held {
        let path = dedens_testkit::path("zones/rfc4035_appendix_a.zone");
        let zone = crate::zones::stored(&apex(), &path).unwrap();
        let kept = Kept {
            refreshed: 0,
            expires: 3_600_000,
        };
        Held {
            primaries: Vec::new(),
            version: Some((Arc::new(zone), kept)),
            disk: Disk::new(dir.to_path_buf()),
            next: 3600,
            tries: 0,
            refreshing: Some(Refreshing {
                number: 0,
                abort: AbortHandle::new_pair().0,
            }),
            notified: None,
        }
    }

    /// [`held`] with the SOA's expire `expire` seconds, under its refresh of 3600, its version refreshed at 0.
    fn held_expiring(dir: &Path, expire: u32) -> Held {
        let text = std::fs::read_to_string(dedens_testkit::path("zones/rfc4035_appendix_a.zone"));
        let path = dir.join("expiring.zone");
        std::fs::write(&path, text.unwrap().replace("3600000", &expire.to_string())).unwrap();
        let zone = crate::zones::stored(&apex(), &path).unwrap();
        let kept = Kept {
            refreshed: 0,
            expires: u64::from(expire),
        };
        Held {
            version: Some((Arc::new(zone), kept)),
            ..held(dir)
        }
    }

    /// The timers of the version of `zone`.
    fn kept(zone: &Held) -> Kept {
        zone.version.as_ref().map(|(_, kept)| *kept).unwrap()
    }

    /// A configuration that leaves the zones as they were is not sent to the thread again; one that changes a
    /// primary's key, address or order, adds or drops a zone, is (D215).
    #[test]
    fn the_thread_is_told_only_what_changed() {
        let (wakes, _) = mpsc::channel();
        let mut secondaries = Secondaries::new(Path::new("/a"), wakes, &Notifies::default());
        let (commands, told) = flume::unbounded();
        secondaries.commands = Some(commands);
        let zone = |label: &str, address: &str, secret: &[u8]| Secondary {
            apex: format!("{label}.example.").parse().unwrap(),
            primaries: vec![Primary {
                address: address.parse().unwrap(),
                key: Some(
                    dedens_tsig::Key::new(
                        "k.".parse().unwrap(),
                        dedens_tsig::Algorithm::HmacSha256,
                        secret.to_vec(),
                    )
                    .unwrap(),
                ),
            }],
        };
        let mut told_so_far = 0;
        let mut configured = |zones: Vec<Secondary>, sent: bool| {
            secondaries.configure(Path::new("/a"), zones);
            told_so_far += usize::from(sent);
            assert_eq!(told.len(), told_so_far);
        };
        configured(vec![zone("a", "192.0.2.1:53", b"one")], true);
        configured(vec![zone("a", "192.0.2.1:53", b"one")], false);
        configured(vec![zone("a", "192.0.2.1:53", b"two")], true);
        configured(vec![zone("a", "192.0.2.2:53", b"two")], true);
        configured(
            vec![
                zone("a", "192.0.2.2:53", b"two"),
                zone("b", "192.0.2.2:53", b"two"),
            ],
            true,
        );
        configured(Vec::new(), true);
        configured(Vec::new(), false);
    }

    /// A new `state_dir` takes a restart once the thread runs, and is taken as is before (D215).
    #[test]
    fn a_new_state_dir_is_told_only_once_the_thread_runs() {
        let (wakes, _) = mpsc::channel();
        let mut secondaries = Secondaries::new(Path::new("/a"), wakes, &Notifies::default());
        secondaries.configure(Path::new("/b"), Vec::new());
        assert_eq!(
            secondaries.state_dir,
            Path::new("/b"),
            "adopted before the thread"
        );
        assert_eq!(secondaries.warned, None);
        secondaries.commands = Some(flume::unbounded().0);
        secondaries.configure(Path::new("/b"), Vec::new());
        assert_eq!(secondaries.warned, None, "the same one is no news");
        secondaries.configure(Path::new("/c"), Vec::new());
        assert_eq!(
            secondaries.state_dir,
            Path::new("/b"),
            "kept once the thread runs"
        );
        assert_eq!(secondaries.warned.as_deref(), Some(Path::new("/c")));
        secondaries.configure(Path::new("/d"), Vec::new());
        assert_eq!(secondaries.warned.as_deref(), Some(Path::new("/d")));
        secondaries.configure(Path::new("/b"), Vec::new());
        assert_eq!(
            secondaries.warned.as_deref(),
            Some(Path::new("/d")),
            "the one kept is no news after a warning"
        );
    }

    /// The zones read before the thread are the ones it starts with, not read again.
    #[test]
    fn the_thread_is_given_the_zones_restored() {
        let (wakes, _) = mpsc::channel();
        let restored = Restored(BTreeMap::from([(apex(), held(Path::new("/a")))]));
        let secondaries =
            Secondaries::new(Path::new("/a"), wakes, &Notifies::default()).with_restored(restored);
        assert_eq!(secondaries.restored.0.len(), 1);
    }

    /// A thread that is gone is not told: the zones stay to be sent, not marked told.
    #[test]
    fn the_zones_are_told_only_when_sent() {
        let (wakes, _) = mpsc::channel();
        let mut secondaries = Secondaries::new(Path::new("/a"), wakes, &Notifies::default());
        let (commands, gone) = flume::unbounded();
        drop(gone);
        secondaries.commands = Some(commands);
        let zone = Secondary {
            apex: "a.example.".parse().unwrap(),
            primaries: Vec::new(),
        };
        secondaries.configure(Path::new("/a"), vec![zone]);
        assert_eq!(secondaries.told, Vec::new());
    }

    /// RFC 1034 §4.3.5: a primary that answered sets the refresh, one that did not the retry, each 90 to 100% of
    /// the SOA's (D215); up to date, the expire starts again and is kept on disk; behind, it runs on.
    #[test]
    fn rfc1034_4_3_5_the_soa_times_the_next_refresh() {
        let dir = tempfile::tempdir().unwrap();
        let mut zone = held(dir.path());
        assert!(refreshed_zone(&apex(), &mut zone, Outcome::UpToDate, (10_000, 0)).is_none());
        assert_eq!(zone.next, 10_000 + 3240);
        let renewed = Kept {
            refreshed: 10_000,
            expires: 3_610_000,
        };
        assert_eq!(kept(&zone), renewed);
        let timers = std::fs::read_to_string(dir.path().join("timers")).unwrap();
        assert_eq!(timers, "refreshed 10000\nexpires 3610000\n");

        refreshed_zone(&apex(), &mut zone, Outcome::Failed, (20_000, 0));
        assert_eq!(zone.next, 20_000 + 270);
        assert_eq!(kept(&zone), renewed, "a failure leaves the expire running");

        let primary = SocketAddr::from((Ipv4Addr::LOCALHOST, 53));
        let behind = Outcome::Behind {
            primary,
            serial: Serial::new(1),
        };
        refreshed_zone(&apex(), &mut zone, behind, (30_000, u64::MAX));
        assert_eq!(zone.next, 30_000 + 3240 + u64::MAX % 360);
        assert_eq!(
            kept(&zone),
            renewed,
            "a primary behind leaves the expire running"
        );
    }

    /// An expire under the refresh and the retry: neither is set past it, and the zone, expired, is tried again
    /// at once and from its first try (Knot `zone_perform_expire`: next refresh and expire now).
    #[test]
    fn a_refresh_is_not_set_past_the_expire_and_an_expired_zone_is_due_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let mut zone = held_expiring(dir.path(), 1000);
        refreshed_zone(&apex(), &mut zone, Outcome::UpToDate, (10_000, 0));
        assert_eq!(kept(&zone).expires, 11_000);
        assert_eq!(zone.next, 11_000, "the refresh, 13 240, is capped");
        refreshed_zone(&apex(), &mut zone, Outcome::Failed, (10_800, 0));
        assert_eq!(zone.next, 11_000, "the retry, 11 070, is capped");
        refreshed_zone(&apex(), &mut zone, Outcome::Failed, (10_000, 0));
        assert_eq!(zone.next, 10_270, "a retry before the expire is kept");

        let apex = apex();
        let mut zones = BTreeMap::from([(apex.clone(), Held { tries: 4, ..zone })]);
        let (wakes, _woken) = mpsc::channel();
        expire(&mut zones, 11_000, &wakes);
        let expired = &zones[&apex];
        assert!(expired.version.is_none());
        assert_eq!((expired.next, expired.tries), (11_000, 0));
    }

    /// A zone read from disk with its refresh past its expire is refreshed at the expire.
    #[test]
    fn a_zone_read_from_disk_is_refreshed_no_later_than_its_expire() {
        use super::{adopt, zone_dir};

        let dir = tempfile::tempdir().unwrap();
        let held = held_expiring(dir.path(), 1000);
        let (zone, kept) = held.version.unwrap();
        Disk::new(zone_dir(dir.path(), &apex()))
            .full(&zone, kept)
            .unwrap();
        let read = adopt(&apex(), Vec::new(), dir.path(), (500, 0));
        assert_eq!((read.version.is_some(), read.next), (true, 1000));
    }

    /// Knot `zone_bootstrap_next`: a zone without a version is tried again sooner than its SOA would say, which it
    /// does not have.
    #[test]
    fn a_zone_without_a_version_is_tried_again_sooner() {
        let dir = tempfile::tempdir().unwrap();
        let mut zone = Held {
            version: None,
            ..held(dir.path())
        };
        for tries in 1..=3 {
            refreshed_zone(&apex(), &mut zone, Outcome::Failed, (0, 0));
            assert_eq!(zone.tries, tries);
            assert_eq!(zone.next, bootstrap_at(0, tries, 0));
        }
    }

    /// At most [`IN_FLIGHT`] refreshes are under way; while no more can start, the task sleeps to the next expire,
    /// not to the refreshes waiting, already due.
    #[test]
    fn at_most_in_flight_refreshes_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let mut zones: BTreeMap<_, _> = (0..=IN_FLIGHT)
            .map(|n| {
                let apex: Name<'static> = format!("z{n}.example.").parse().unwrap();
                let zone = Held {
                    refreshing: None,
                    ..held(dir.path())
                };
                (apex, zone)
            })
            .collect();
        let mut numbers = 0..;
        let started = start(&mut zones, 3600, IN_FLIGHT, &mut numbers);
        assert_eq!(started.len(), IN_FLIGHT);
        assert_eq!(started.last().map(|start| start.number), Some(7));
        let serial = started.first().and_then(|start| start.ours);
        assert_eq!(serial.map(Serial::get), Some(1_081_539_377));
        assert_eq!(soonest(&zones, IN_FLIGHT - 1), Some(3600));
        assert_eq!(soonest(&zones, IN_FLIGHT), Some(3_600_000));
        assert_eq!(start(&mut zones, 3600, 1, &mut numbers).len(), 1);
        assert!(start(&mut zones, 3600, 1, &mut numbers).is_empty());
    }

    /// The zones due are started the one that has waited longest first, the apexes in order among equals, not the
    /// apexes' order alone: at a start with many zones, the retries overdue do not wait behind the new.
    #[test]
    fn the_zone_that_waited_longest_is_started_first() {
        let dir = tempfile::tempdir().unwrap();
        let mut zones: BTreeMap<_, _> = [
            ("a", 3000),
            ("b", 1000),
            ("c", 2000),
            ("d", 1000),
            ("e", 4000),
        ]
        .into_iter()
        .map(|(label, next)| {
            let apex: Name<'static> = format!("{label}.example.").parse().unwrap();
            let zone = Held {
                refreshing: None,
                next,
                ..held(dir.path())
            };
            (apex, zone)
        })
        .collect();
        let started = start(&mut zones, 3600, 3, &mut (0..));
        let apexes: Vec<_> = started.iter().map(|start| start.apex.to_string()).collect();
        assert_eq!(apexes, ["b.example.", "d.example.", "c.example."]);
    }

    /// A zone dropped by a configuration aborts its refresh under way, which frees its slot; one that is kept does
    /// not.
    #[test]
    fn a_zone_dropped_aborts_its_refresh() {
        use dedens_net::io::Compio;
        use futures_util::FutureExt as _;
        use futures_util::future::{Abortable, Aborted, pending};
        use futures_util::stream::{FuturesUnordered, StreamExt as _};

        use super::configure;

        let dir = tempfile::tempdir().unwrap();
        let (kept, gone): (Name<'static>, Name<'static>) = (
            "kept.example.".parse().unwrap(),
            "gone.example.".parse().unwrap(),
        );
        let mut zones = BTreeMap::new();
        for apex in [&kept, &gone] {
            let zone = Held {
                refreshing: None,
                ..held(dir.path())
            };
            zones.insert(apex.clone(), zone);
        }
        let mut under_way = FuturesUnordered::new();
        for start in start(&mut zones, 3600, IN_FLIGHT, &mut (0..)) {
            under_way.push(Abortable::new(pending::<()>(), start.registration));
        }
        assert_eq!(under_way.len(), 2);
        let secondaries = vec![Secondary {
            apex: kept,
            primaries: Vec::new(),
        }];
        let (wakes, _woken) = mpsc::channel();
        let zones = configure(zones, secondaries, dir.path(), (&Compio, &wakes));
        assert_eq!(under_way.next().now_or_never(), Some(Some(Err(Aborted))));
        assert!(
            under_way.next().now_or_never().is_none(),
            "the other goes on"
        );
        assert_eq!(under_way.len(), 1);
        drop(zones);
        assert_eq!(under_way.next().now_or_never(), Some(Some(Err(Aborted))));
    }

    /// RFC 1034 §4.3.5: a version is dropped at its expire, and the thread reloading told.
    #[test]
    fn rfc1034_4_3_5_a_version_is_dropped_at_its_expire() {
        let dir = tempfile::tempdir().unwrap();
        let mut zones = BTreeMap::from([(apex(), held(dir.path()))]);
        let (wakes, woken) = mpsc::channel();
        expire(&mut zones, 3_599_999, &wakes);
        assert!(woken.try_recv().is_err());
        expire(&mut zones, 3_600_000, &wakes);
        assert!(zones[&apex()].version.is_none());
        assert!(matches!(woken.try_recv(), Ok(Wake::Zone(apex, None)) if apex == self::apex()));
    }

    /// A configuration keeps the zones it names, their versions and timers with its primaries, and drops the others;
    /// a zone kept is not sent again.
    #[test]
    fn a_configuration_keeps_its_zones_with_their_new_primaries() {
        use dedens_net::io::Compio;

        use super::configure;

        let dir = tempfile::tempdir().unwrap();
        let gone: Name<'static> = "gone.example.".parse().unwrap();
        let zones = BTreeMap::from([(apex(), held(dir.path())), (gone, held(dir.path()))]);
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, 5353));
        let secondaries = vec![Secondary {
            apex: apex(),
            primaries: vec![Primary { address, key: None }],
        }];
        let (wakes, woken) = mpsc::channel();
        let zones = configure(zones, secondaries, dir.path(), (&Compio, &wakes));
        assert_eq!(zones.keys().cloned().collect::<Vec<_>>(), [apex()]);
        let zone = &zones[&apex()];
        let primaries: Vec<_> = zone.primaries.iter().map(|p| p.address).collect();
        assert_eq!(primaries, [address]);
        assert_eq!((zone.next, kept(zone).expires), (3600, 3_600_000));
        assert!(woken.try_recv().is_err());
    }

    /// RFC 1034 §4.3.5: a version kept on disk is served up to its expire, not at it; without one, the zone is
    /// refreshed at once.
    #[test]
    fn rfc1034_4_3_5_a_version_on_disk_is_read_before_its_expire() {
        use super::{adopt, zone_dir};

        let dir = tempfile::tempdir().unwrap();
        let zone = held(dir.path()).version.map(|(zone, _)| zone).unwrap();
        let kept = Kept {
            refreshed: 0,
            expires: 3_600_000,
        };
        Disk::new(zone_dir(dir.path(), &apex()))
            .full(&zone, kept)
            .unwrap();
        let read = adopt(&apex(), Vec::new(), dir.path(), (3_599_999, 0));
        assert_eq!((read.version.is_some(), read.next), (true, 3240));
        let expired = adopt(&apex(), Vec::new(), dir.path(), (3_600_000, 0));
        assert_eq!(
            (expired.version.is_some(), expired.next),
            (false, 3_600_000)
        );
    }

    /// The zones read before the listeners start are those with a version on disk, all held, with the primaries
    /// of the configuration.
    #[test]
    fn the_zones_of_a_start_configuration_are_read_from_their_files() {
        use dedens_net::io::Compio;

        use super::zone_dir;

        let dir = tempfile::tempdir().unwrap();
        let zone = held(dir.path()).version.map(|(zone, _)| zone).unwrap();
        let kept = Kept {
            refreshed: 0,
            expires: 1 << 40,
        };
        Disk::new(zone_dir(dir.path(), &apex()))
            .full(&zone, kept)
            .unwrap();
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, 5353));
        let primaries = vec![Primary { address, key: None }];
        let bare: Name<'static> = "bare.example.".parse().unwrap();
        let secondaries = [
            Secondary {
                apex: apex(),
                primaries: primaries.clone(),
            },
            Secondary {
                apex: bare.clone(),
                primaries: Vec::new(),
            },
        ];
        let restored = Restored::read(&Compio, &secondaries, dir.path());
        let versions: Vec<_> = restored.versions().map(|(apex, _)| apex.clone()).collect();
        assert_eq!(versions, [apex()]);
        assert_eq!(restored.0.len(), 2);
        let held = &restored.0[&apex()];
        let read: Vec<_> = held.primaries.iter().map(|p| p.address).collect();
        assert_eq!(read, [address]);
        assert!(restored.0[&bare].version.is_none());
    }

    /// The jitter is drawn from the I/O's random bytes: two draws are the same once in 2^64.
    #[test]
    fn the_jitter_is_drawn_at_random() {
        use dedens_net::io::Compio;

        assert_ne!(super::draw(&Compio), super::draw(&Compio));
    }

    /// RFC 1996 §3.11, D217: a NOTIFY makes the zone due now, its primary of the NOTIFY's address asked first, the
    /// others after in their order; one during a refresh makes it due once the refresh ends (§4.4), whatever it
    /// found, and once only.
    #[test]
    fn rfc1996_s3_11_a_notify_refreshes_from_its_primary_first() {
        let dir = tempfile::tempdir().unwrap();
        let primary = |address: &str| Primary {
            address: address.parse().unwrap(),
            key: None,
        };
        let mut zone = Held {
            primaries: vec![
                primary("192.0.2.1:53"),
                primary("192.0.2.2:53"),
                primary("192.0.2.3:53"),
                primary("192.0.2.2:5353"),
            ],
            refreshing: None,
            ..held(dir.path())
        };
        zone.notified("192.0.2.2".parse().unwrap(), 100);
        assert_eq!(zone.next, 100);
        let mut zones = BTreeMap::from([(apex(), zone)]);
        let started = start(&mut zones, 100, IN_FLIGHT, &mut (0..));
        let asked: Vec<_> = (started[0].primaries.iter())
            .map(|primary| primary.address.to_string())
            .collect();
        assert_eq!(
            asked,
            [
                "192.0.2.2:53",
                "192.0.2.2:5353",
                "192.0.2.1:53",
                "192.0.2.3:53"
            ]
        );
        let zone = zones.get_mut(&apex()).unwrap();
        zone.notified("192.0.2.3".parse().unwrap(), 200);
        assert_eq!(zone.next, 100, "not due while under way");
        zone.refreshing = None;
        refreshed_zone(&apex(), zone, Outcome::UpToDate, (300, 0));
        assert_eq!(zone.next, 300, "due again once it ends");
        let started = start(&mut zones, 300, IN_FLIGHT, &mut (1..));
        assert_eq!(started[0].primaries[0].address.to_string(), "192.0.2.3:53");
        let zone = zones.get_mut(&apex()).unwrap();
        zone.refreshing = None;
        refreshed_zone(&apex(), zone, Outcome::UpToDate, (400, 0));
        assert_eq!(zone.next, 400 + 3240, "the refresh's timer after");
    }

    /// D217: the NOTIFY requests waiting are bounded by [`MAX_NOTIFIED`]: one past it is dropped, not waited for.
    #[test]
    fn the_notify_requests_waiting_are_bounded() {
        use super::{MAX_NOTIFIED, Notifies};

        let queue = Notifies::default();
        let from = "192.0.2.1".parse().unwrap();
        let notified = dedens_server::Notified::new(apex(), from);
        for _ in 0..=MAX_NOTIFIED {
            queue.hand(notified.clone());
        }
        assert_eq!(queue.receiver.len(), MAX_NOTIFIED);
    }

    /// The counters of the refreshes, by result, and of the expires are described and counted.
    #[test]
    fn refreshes_and_expires_are_counted() {
        use metrics_util::debugging::{DebugValue, DebuggingRecorder};

        use super::{EXPIRED, REFRESHES, describe};

        let dir = tempfile::tempdir().unwrap();
        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        let mut zones = BTreeMap::from([(apex(), held(dir.path()))]);
        let (wakes, _woken) = mpsc::channel();
        metrics::with_local_recorder(&recorder, || {
            describe();
            if let Some(zone) = zones.get_mut(&apex()) {
                refreshed_zone(&apex(), zone, Outcome::UpToDate, (0, 0));
                refreshed_zone(&apex(), zone, Outcome::Failed, (0, 0));
            }
            expire(&mut zones, 3_600_000, &wakes);
        });
        let mut counted: Vec<_> = (snapshotter.snapshot().into_vec().into_iter())
            .map(|(key, _, description, value)| {
                let labels: Vec<_> = key.key().labels().map(|l| l.value().to_owned()).collect();
                let count = match value {
                    DebugValue::Counter(count) => count,
                    _ => u64::MAX,
                };
                let name = key.key().name().to_owned();
                (name, labels, description.is_some(), count)
            })
            .collect();
        counted.sort();
        let metric = |name: &str, label: &[&str]| {
            let labels = label.iter().map(|&l| l.to_owned()).collect();
            (name.to_owned(), labels, true, 1)
        };
        assert_eq!(
            counted,
            [
                metric(EXPIRED, &[]),
                metric(REFRESHES, &["failed"]),
                metric(REFRESHES, &["uptodate"]),
            ]
        );
    }
}
