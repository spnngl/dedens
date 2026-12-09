//! `dedensd`'s secondary zones (D215) in the simulator (D219): `dedensd` at [`SECONDARY`] keeps `JAIN.AD.JP.`, the
//! zone of RFC 1995 §7, transferred from `dedensd` at [`PRIMARY`], which serves its first generation (serial 1)
//! and, once restarted, its third (serial 3) with the changes from the first (D214). Each scenario breaks one thing
//! on the way: the NOTIFY, the primary for longer than the expire, the TCP connection of an AXFR, the clocks of a
//! TSIG key, the secondary itself. `transfer` is the primary's side and `notify` the notifier's; this family is the
//! secondary's task, its timers and its files, each seed's in a directory of its own.

use std::cell::{Cell, RefCell};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use dedens_net::notify::{Answered, NotifyError, Retries, notify};
use dedens_net::transfer::stream::StreamError;
use dedens_net::transfer::{self, TransferError};
use dedens_proto::rdata::RData;
use dedens_proto::{Message, Name, Question, Rcode, RecordType, TsigError, Ttl};
use dedens_server::{
    Action, Authoritative, Clock, Forward, Grant, History, Pipeline, Server as Upstream, Stage,
    ZoneAccess,
};
use dedens_sim::client::Carrier;
use dedens_sim::fault::{Fault, Node, Server};
use dedens_sim::framing;
use dedens_sim::io::Sim;
use dedens_sim::resolver::wall_clock;
use dedens_sim::seed::{self, Rng, Seed};
use dedens_sim::stub::{CheckError, Outcome, Stub, question};
use dedens_sim::topology::Topology;
use dedens_sim::trace::Trace;
use dedens_testkit::authoritative::TSIG_KEY;
use dedens_tsig::{Key, Keyring, ResponseError};
use dedens_zone::{Source, Zone};
use dedensd::SimulatedZone;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::time::{Instant, sleep};
use turmoil::net::{TcpListener, TcpStream, UdpSocket};

use crate::util::{SECOND, SEEDS, answered};

/// The primary: `NS.JAIN.AD.JP.`, the zone's server (RFC 1995 §7).
const PRIMARY: IpAddr = IpAddr::V4(Ipv4Addr::new(133, 69, 136, 1));

/// The secondary, at an address for documentation (RFC 5737).
const SECONDARY: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53));

/// The host that notifies the secondary, or relays its transfers: an address for documentation too.
const ASIDE: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));

/// The DNS port.
const PORT: u16 = 53;

/// The step of the simulation: the latencies of its links are tens of milliseconds.
const TICK: Duration = Duration::from_millis(10);

/// The stream of the seed of a client's own [`Sim`], past the clients' (1 and up).
const STREAM: u64 = 9;

/// The default epoch of a run, 2026-01-01 (1 767 225 600 s): the scenario of the expire sets it.
const EPOCH: Duration = Duration::from_hours(490_896);

/// The zone's apex.
fn apex() -> Name<'static> {
    "JAIN.AD.JP.".parse().expect("a name")
}

/// The generation `n` of the zone, in `testdata/zones/rfc1995_jain_v{n}.zone`, records without a TTL at
/// `dedensd`'s 3600 seconds (D208).
fn generation(n: u8) -> Arc<Zone> {
    loaded(&dedens_testkit::path("zones").join(format!("rfc1995_jain_v{n}.zone")))
}

/// The zone in the file at `path`.
fn loaded(path: &Path) -> Arc<Zone> {
    let name = path.display().to_string();
    let text = std::fs::read(path).expect("the zone file");
    let source = Source {
        name: &name,
        text: &text,
        default_ttl: Some(Ttl::from_wire(3600)),
    };
    let mut include = |_: &str| Err("no $INCLUDE".to_owned());
    let loaded = Zone::load(
        apex(),
        source,
        &mut include,
        &dedens_zone::Limits::default(),
    );
    Arc::new(loaded.expect("the zone loads").zone)
}

/// The access lists permitting `action` to every client, with `key` when given.
fn everyone(action: Action, key: Option<&Key>) -> ZoneAccess {
    let networks = [
        "0.0.0.0/0".parse().expect("a network"),
        "::/0".parse().expect("a network"),
    ];
    ZoneAccess::default().with(action, [Grant::new(networks, key)])
}

/// An authoritative stage serving `zone`, after the changes of `history`, its transfers open to every client
/// signing with `key`, or to all without.
fn serving(zone: &Arc<Zone>, history: History, key: Option<&Key>) -> Pipeline {
    let access = everyone(Action::Transfer, key);
    let stage = Authoritative::guarded([(Arc::clone(zone), access)])
        .expect("one zone")
        .with_history(&apex(), history);
    Pipeline::new(vec![Stage::Authoritative(stage)])
}

/// The primary's pipeline at each start: the first generation, then the third, with the changes from the first, as
/// a reload keeps them (D214).
fn primary() -> impl Fn() -> Pipeline {
    let (first, third) = (generation(1), generation(3));
    let changes = Zone::diff(&first, &third).expect("the third generation follows the first");
    let history = History::default().with(changes, third.record_count());
    let started = Cell::new(false);
    move || {
        if started.replace(true) {
            serving(&third, history.clone(), None)
        } else {
            serving(&first, History::default(), None)
        }
    }
}

/// The secondary zone, transferred from `primary` with `key`, NOTIFY permitted from every client.
fn secondary(primary: IpAddr, key: Option<Key>) -> SimulatedZone {
    SimulatedZone {
        apex: apex(),
        primaries: vec![(SocketAddr::new(primary, PORT), key)],
        access: everyone(Action::Notify, None),
    }
}

/// The questions the clients ask: the SOA record, an address of the third generation and one of the first.
fn questions() -> [Question<'static>; 3] {
    [
        Question::new(apex(), RecordType::SOA),
        question("JAIN-BB.JAIN.AD.JP.", RecordType::A),
        question("NEZU.JAIN.AD.JP.", RecordType::A),
    ]
}

/// The secondary at [`SECONDARY`] keeping `zone` in `state_dir`, answering as the first or the third generation,
/// and `dedensd` forwarding to it without a cache.
fn topology(state_dir: &Path, zone: SimulatedZone) -> Topology {
    let mut topology = Topology::new()
        .secondary_at(SECONDARY, state_dir, vec![zone])
        .resolver(|_| {
            let to = Upstream::from(SocketAddr::new(SECONDARY, PORT));
            Pipeline::new(vec![Stage::Forward(Forward::new([to]).expect("a server"))])
        })
        .dedensd()
        .tick(TICK);
    for zone in [generation(1), generation(3)] {
        for question in questions() {
            topology = topology.expecting(answered(&zone, &question));
        }
    }
    topology
}

/// The directory of the zone's files in `state_dir` (D215).
fn zone_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("zones").join("jain.ad.jp.")
}

/// The generation `message` answers from, which the oracle checked is one: the serial of its SOA record, else that
/// of the address it holds; `None` without either, a SERVFAIL.
fn version(message: &Message<'_>) -> Option<u32> {
    let soa =
        (message.answer.iter().chain(&message.authority)).find_map(|record| match record.data() {
            RData::Soa(soa) => Some(soa.serial),
            _ => None,
        });
    let address = (message.answer.first()).map(|record| {
        if record.name == "NEZU.JAIN.AD.JP.".parse::<Name<'_>>().expect("a name") {
            1
        } else {
            3
        }
    });
    soa.or(address)
}

/// Asks `server` `question` over UDP: the generation of the response, `None` for a SERVFAIL or no response.
async fn ask(
    stub: &Stub,
    server: IpAddr,
    question: Question<'static>,
) -> Result<Option<u32>, CheckError> {
    let query = Message::query(0, question);
    match stub
        .ask_query(query, SocketAddr::new(server, PORT), Carrier::Udp)
        .await?
    {
        Outcome::Answered(answer) => Ok(version(&answer.message)),
        Outcome::Failed(_) | Outcome::Io(_) => Ok(None),
    }
}

/// Asks the secondary its SOA record every `every` until it answers `serial`: the time since `start` it did, or
/// `None` past `until`.
async fn awaited(
    stub: &Stub,
    serial: u32,
    (start, until, every): (Instant, Duration, Duration),
) -> Result<Option<Duration>, CheckError> {
    while start.elapsed() < until {
        if ask(stub, SECONDARY, Question::new(apex(), RecordType::SOA)).await? == Some(serial) {
            return Ok(Some(start.elapsed()));
        }
        sleep(every).await;
    }
    Ok(None)
}

/// A `state_dir` of its own for a run.
fn state_dir() -> tempfile::TempDir {
    tempfile::tempdir().expect("a temporary directory")
}

/// The primary restarted at 10 s with the third generation, the secondary notified of it at 12 s from [`ASIDE`]
/// over a link cut from the start if `lost`, the run `duration` long by steps of `tick`; `check` runs as a client too.
fn notified<F, Fut>(
    seed: Seed,
    state_dir: &Path,
    (duration, tick, lost): (Duration, Duration, bool),
    check: F,
) where
    F: FnOnce(Stub) -> Fut,
    Fut: Future<Output = turmoil::Result> + 'static,
{
    let mut world = topology(state_dir, secondary(PRIMARY, None))
        .dedensd_at(PRIMARY, primary())
        .duration(duration)
        .tick(tick)
        .build(seed);
    world.fault(10 * SECOND, Fault::Crash(Server::Authority(PRIMARY)));
    world.fault(
        10 * SECOND + tick,
        Fault::Bounce(Server::Authority(PRIMARY)),
    );
    if lost {
        world.fault(
            Duration::ZERO,
            Fault::Partition(Node::Host(ASIDE), Node::Host(SECONDARY)),
        );
    }
    let soa = generation(3).soa_record();
    world.client_at(ASIDE, async move |_| {
        let io = Sim::new(
            Rc::new(RefCell::new(Rng::new(seed, STREAM))),
            ASIDE,
            Trace::new(),
        );
        sleep(12 * SECOND).await;
        let outcome = notify(
            &io,
            SocketAddr::new(SECONDARY, PORT),
            &soa,
            None,
            Retries::default(),
        )
        .await;
        if lost {
            assert!(
                matches!(outcome, Err(NotifyError::Unanswered(None))),
                "{outcome:?}"
            );
        } else {
            assert!(matches!(outcome, Ok(Answered::Acknowledged)), "{outcome:?}");
        }
        Ok(())
    });
    world.client(check);
    world.run().expect("the run passes its checks");
}

/// RFC 1996 §3.11: the NOTIFY has the secondary refresh at once, by IXFR from its serial (RFC 1995 §4), journaled
/// (D215): the third generation is served within a second, where its refresh timer says 540 s at the earliest.
#[test]
fn rfc1996_s3_11_a_notify_brings_the_new_version_by_ixfr() {
    seed::each(SEEDS, |seed| {
        let dir = state_dir();
        let text = zone_dir(dir.path()).join("zone");
        notified(
            seed,
            dir.path(),
            (20 * SECOND, TICK, false),
            async move |stub| {
                let start = Instant::now();
                let first = awaited(&stub, 1, (start, 10 * SECOND, 10 * TICK)).await?;
                assert!(first.is_some(), "the first generation transferred");
                sleep((12 * SECOND).saturating_sub(start.elapsed())).await;
                let third = awaited(&stub, 3, (start, 13 * SECOND, 10 * TICK)).await?;
                assert!(
                    third.is_some(),
                    "the third generation transferred on the NOTIFY"
                );
                // An AXFR writes the zone's text again; the changes of an IXFR go to the journal.
                let kept = loaded(&text).soa().serial;
                assert_eq!(kept, 1, "the text kept, the changes journaled");
                Ok(())
            },
        );
    });
}

/// RFC 1995 §4, RFC 1034 §4.3.5: through a resolver, each answer of the secondary is of the first generation or of
/// the third, never of both nor of the second, and none of the first follows one of the third: the version changes
/// at once, between two answers.
#[test]
fn rfc1995_s4_a_resolver_sees_the_old_version_or_the_new_never_a_mix() {
    seed::each(SEEDS, |seed| {
        let dir = state_dir();
        notified(
            seed,
            dir.path(),
            (20 * SECOND, TICK, false),
            async move |stub| {
                let mut last = None;
                let start = Instant::now();
                for question in questions().into_iter().cycle() {
                    if start.elapsed() > 15 * SECOND {
                        break;
                    }
                    if let Outcome::Answered(answer) = stub.ask(question, Carrier::Udp).await? {
                        let seen = version(&answer.message);
                        assert!(seen >= last, "{seen:?} after {last:?}");
                        last = seen.or(last);
                    }
                    sleep(5 * TICK).await;
                }
                assert_eq!(last, Some(3), "the third generation reached");
                Ok(())
            },
        );
    });
}

/// RFC 1034 §4.3.5: the NOTIFY lost, the secondary refreshes at its timer, the SOA's 600 s less up to a tenth
/// (D215), and moves to the third generation then.
#[test]
fn rfc1034_s4_3_5_a_lost_notify_is_caught_up_by_the_refresh_timer() {
    seed::each(SEEDS, |seed| {
        let dir = state_dir();
        // Ten minutes by steps of a second: the links take up to 100 ms, delivered at the next step.
        notified(
            seed,
            dir.path(),
            (630 * SECOND, SECOND, true),
            async move |stub| {
                let start = Instant::now();
                let first = awaited(&stub, 1, (start, 10 * SECOND, SECOND)).await?;
                assert!(first.is_some(), "the first generation transferred");
                let third = awaited(&stub, 3, (start, 620 * SECOND, 5 * SECOND)).await?;
                let third = third.expect("the third generation transferred at the refresh");
                assert!(third >= 540 * SECOND, "{third:?}");
                Ok(())
            },
        );
    });
}

/// RFC 1034 §4.3.5: a secondary whose primary is gone past the zone's expire answers SERVFAIL, then serves the zone
/// again once the primary is back. The expire is 3 600 000 s, 41 days: a first run, 41 days less a minute before
/// the second, transfers the zone; the second starts the secondary again from its files, the primary cut until
/// 90 s.
#[test]
fn rfc1034_s4_3_5_a_zone_past_its_expire_answers_servfail_until_transferred_again() {
    // The SOA expire, 3 600 000 s.
    let expire = Duration::from_hours(1000);
    seed::each(SEEDS, |seed| {
        let dir = state_dir();
        let mut world = topology(dir.path(), secondary(PRIMARY, None))
            .dedensd_at(PRIMARY, primary())
            .epoch(UNIX_EPOCH + EPOCH - expire + 60 * SECOND)
            .duration(5 * SECOND)
            .build(seed);
        world.client(async move |stub| {
            let first = awaited(&stub, 1, (Instant::now(), 4 * SECOND, TICK)).await?;
            assert!(first.is_some(), "the first generation transferred");
            Ok(())
        });
        world.run().expect("the first run passes its checks");
        let mut world = topology(dir.path(), secondary(PRIMARY, None))
            .dedensd_at(PRIMARY, primary())
            .epoch(UNIX_EPOCH + EPOCH)
            .duration(180 * SECOND)
            .tick(10 * TICK)
            .build(seed);
        let link = (Node::Host(PRIMARY), Node::Host(SECONDARY));
        world.fault(Duration::ZERO, Fault::Partition(link.0, link.1));
        world.fault(90 * SECOND, Fault::Repair(link.0, link.1));
        world.client(async move |stub| {
            let start = Instant::now();
            let soa = || Question::new(apex(), RecordType::SOA);
            // The files are read before the first query (D215): no SERVFAIL window at the start.
            assert_eq!(
                ask(&stub, SECONDARY, soa()).await?,
                Some(1),
                "read from its files"
            );
            sleep((59 * SECOND).saturating_sub(start.elapsed())).await;
            assert_eq!(
                ask(&stub, SECONDARY, soa()).await?,
                Some(1),
                "before its expire"
            );
            sleep(2 * SECOND).await;
            assert_eq!(
                ask(&stub, SECONDARY, soa()).await?,
                None,
                "after its expire"
            );
            let again = awaited(&stub, 1, (start, 170 * SECOND, SECOND)).await?;
            let again = again.expect("transferred again");
            assert!(again > 90 * SECOND, "{again:?}");
            Ok(())
        });
        world.run().expect("the second run passes its checks");
    });
}

/// How the relay of [`cutting`] breaks its first AXFR, halfway through the response.
enum Cut {
    /// The connection closed.
    Closed,
    /// The connection kept open, nothing more sent: the secondary must close it by its own bound. The relay leaves
    /// the [`Stall`] there, on its own clock, which, as the test's, starts with the run.
    Stalled(Rc<Cell<Option<Stall>>>),
}

/// When, from the start of the relay, it stalled a transfer and when the secondary closed it.
#[derive(Clone, Copy, Debug)]
struct Stall {
    /// The relay's last byte sent.
    began: Duration,
    /// The read of the relay ended: the secondary's close.
    closed: Duration,
}

/// Relays to [`PRIMARY`] what comes to [`ASIDE`]: each datagram and its response, then the first TCP connection,
/// an AXFR, broken by `cut` halfway through the response, then the second whole. Returns once that one ends.
async fn cutting(cut: Cut) -> turmoil::Result {
    let launched = Instant::now();
    let bound = SocketAddr::from((Ipv4Addr::UNSPECIFIED, PORT));
    let (udp, tcp) = (
        UdpSocket::bind(bound).await?,
        TcpListener::bind(bound).await?,
    );
    let primary = SocketAddr::new(PRIMARY, PORT);
    let mut buf = vec![0; 65_535];
    let mut connections = 0;
    loop {
        tokio::select! {
            biased;
            accepted = tcp.accept() => {
                let (mut from, _) = accepted?;
                let mut to = TcpStream::connect(primary).await?;
                framing::write(&mut to, &framing::read(&mut from).await?).await?;
                let response = framing::read(&mut to).await?;
                connections += 1;
                if connections == 1 {
                    let length = u16::try_from(response.len())?.to_be_bytes();
                    from.write_all(&length).await?;
                    from.write_all(&response[..response.len() / 2]).await?;
                    if let Cut::Stalled(seen) = &cut {
                        let began = launched.elapsed();
                        // The secondary sends nothing more: the read ends when it closes.
                        let _ = from.read(&mut [0]).await;
                        seen.set(Some(Stall { began, closed: launched.elapsed() }));
                    }
                    // Dropped, if not by the secondary: the connection closes in the middle of the message.
                    continue;
                }
                framing::write(&mut from, &response).await?;
                // The secondary reads the end of the transfer before closing.
                let _ = framing::read(&mut from).await;
                return Ok(());
            }
            received = udp.recv_from(&mut buf) => {
                let (len, from) = received?;
                let relay = UdpSocket::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))).await?;
                relay.send_to(&buf[..len], primary).await?;
                let mut response = vec![0; 65_535];
                if let Ok(received) = tokio::time::timeout(SECOND, relay.recv_from(&mut response)).await {
                    let (len, _) = received?;
                    udp.send_to(&response[..len], from).await?;
                }
            }
        }
    }
}

/// RFC 5936 §2.3: an AXFR whose connection closes before its end is no transfer, the zone stays unavailable; the
/// secondary asks again on a new connection, its retry timer later, not at once and not without end, and gets it.
#[test]
fn rfc5936_s2_3_a_transfer_cut_mid_axfr_is_tried_again_on_a_new_connection() {
    seed::each(SEEDS, |seed| {
        let dir = state_dir();
        let mut world = topology(dir.path(), secondary(ASIDE, None))
            .dedensd_at(PRIMARY, primary())
            .duration(70 * SECOND)
            .build(seed);
        world.client_at(ASIDE, async |_| cutting(Cut::Closed).await);
        world.client(async move |stub| {
            let soa = || Question::new(apex(), RecordType::SOA);
            let start = Instant::now();
            assert_eq!(
                ask(&stub, SECONDARY, soa()).await?,
                None,
                "nothing transferred yet"
            );
            let first = awaited(&stub, 1, (start, 60 * SECOND, 5 * TICK)).await?;
            let first = first.expect("transferred on the second connection");
            // The retry is due 5 s after the cut at the earliest, the cut a 10 s timeout after the start at least.
            assert!(first > 5 * SECOND, "{first:?}");
            Ok(())
        });
        world.run().expect("the run passes its checks");
    });
}

/// The bound: a message of a transfer read within `Limits::idle` (120 s, D210), as the secondary transfers (D215).
/// The attack: a primary stalls an AXFR halfway through its first message, the connection kept open. The answer:
/// the secondary closes it 120 s later, the zone still unavailable, and transfers it at its next try, D215's
/// backoff after the cut: 5 s to 15 s with the stall its only failed try, and each failed try more makes the wait
/// longer. The metric: `refreshes_total` by result, `failed` at least 1, `full` 1.
#[test]
fn rfc5936_s2_3_a_transfer_stalled_mid_message_is_cut_at_the_idle_bound() {
    let idle = 120 * SECOND;
    seed::each(SEEDS, |seed| {
        let dir = state_dir();
        let mut world = topology(dir.path(), secondary(ASIDE, None))
            .dedensd_at(PRIMARY, primary())
            .duration(idle + 120 * SECOND)
            // A step of 100 ms: the links' latency is under it.
            .tick(10 * TICK)
            .build(seed);
        let stalled = Rc::new(Cell::new(None));
        let seen = Rc::clone(&stalled);
        world.client_at(ASIDE, async move |_| cutting(Cut::Stalled(seen)).await);
        let landed = Rc::new(Cell::new(None));
        let transferred = Rc::clone(&landed);
        world.client(async move |stub| {
            let start = Instant::now();
            sleep(110 * SECOND).await;
            let soa = Question::new(apex(), RecordType::SOA);
            assert_eq!(
                ask(&stub, SECONDARY, soa).await?,
                None,
                "transferred while stalled"
            );
            let first = awaited(&stub, 1, (start, idle + 110 * SECOND, SECOND)).await?;
            transferred.set(Some(first.expect("transferred on the second connection")));
            Ok(())
        });
        let (_, counters) = world.run_counted().expect("the run passes its checks");
        let stall = stalled.get().expect("the AXFR stalled");
        let landed = landed.get().expect("the zone transferred");
        let failed = counters
            .get("dedensd_authoritative_refreshes_total{result=failed}")
            .copied()
            .expect("a failed try");
        let full = counters.get("dedensd_authoritative_refreshes_total{result=full}");
        // From the stall: the secondary's clock runs from its request, a round trip to the primary earlier. Time moves
        // in steps of 100 ms, longer than that round trip: on some seeds request and stall share a step, and the close
        // comes at the bound itself (seed 11075076889796802113).
        let held = stall.closed.saturating_sub(stall.began);
        assert!(
            (119 * SECOND..=idle).contains(&held),
            "closed after {held:?}"
        );
        // The first try or two failed on the seeds where the primary's first answers came late: the stall is the last
        // failed try, the `failed`-th, whose backoff is `5 s × failed²` plus a draw below `5 s × (failed + 1)`, at
        // most 30 s (D215), to the second, and a second more for the secondary's clock in seconds and the stub's polls.
        let backoff = Duration::from_secs(5 * failed * failed)
            ..Duration::from_secs(5 * failed * failed + (5 * (failed + 1)).min(30));
        let after = landed.saturating_sub(stall.closed);
        assert!(
            backoff.start.saturating_sub(SECOND) <= after && after < backoff.end + 2 * SECOND,
            "transferred {after:?} after the cut, {failed} failed: {counters:?}"
        );
        assert_eq!(full, Some(&1), "{counters:?}");
    });
}

/// The bound: one refresh of a zone at a time, the NOTIFY requests received meanwhile one more refresh once it
/// ends (RFC 1996 §4.4, D217). The attack: a hundred NOTIFY requests from a permitted address while the secondary
/// refreshes from a primary that never answers, each refresh ended by `SOA_TIMEOUT` (10 s, D210). The answer: each
/// NOTIFY acknowledged, and two SOA queries to the primary in 35 s, the first refresh's and the one after it, which
/// follows its end by `SOA_TIMEOUT` at once, 10 s later, where the bootstrap backoff would wait 5 s more (D215);
/// the next on that backoff past 40 s. The metric: `refreshes_total{result=failed}` 2,
/// `notifies_total{outcome=accepted}` 100.
#[test]
fn rfc1996_s4_4_a_notify_flood_during_a_refresh_brings_one_more_refresh() {
    const FLOOD: u64 = 100;
    seed::each(SEEDS, |seed| {
        let dir = state_dir();
        let mut world = topology(dir.path(), secondary(PRIMARY, None))
            .duration(35 * SECOND)
            .build(seed);
        // When each datagram came to the primary, from its start.
        let asked = Rc::new(RefCell::new(Vec::<Duration>::new()));
        let counted = Rc::clone(&asked);
        world.sim().host(PRIMARY, move || {
            let counted = Rc::clone(&counted);
            async move {
                let launched = Instant::now();
                let socket =
                    UdpSocket::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, PORT))).await?;
                let mut buf = vec![0; 65_535];
                loop {
                    socket.recv_from(&mut buf).await?;
                    counted.borrow_mut().push(launched.elapsed());
                }
            }
        });
        let soa = generation(1).soa_record();
        world.client_at(ASIDE, async move |_| {
            let io = Sim::new(
                Rc::new(RefCell::new(Rng::new(seed, STREAM))),
                ASIDE,
                Trace::new(),
            );
            let start = Instant::now();
            sleep(SECOND).await;
            for _ in 0..FLOOD {
                let to = SocketAddr::new(SECONDARY, PORT);
                let outcome = notify(&io, to, &soa, None, Retries::default()).await;
                assert!(matches!(outcome, Ok(Answered::Acknowledged)), "{outcome:?}");
            }
            assert!(
                start.elapsed() < 10 * SECOND,
                "the flood within the first refresh"
            );
            // The run lasts as long as its clients.
            tokio::time::sleep_until(start + 34 * SECOND).await;
            Ok(())
        });
        let (_, counters) = world.run_counted().expect("the run passes its checks");
        let asked = asked.borrow();
        let [first, second] = asked[..] else {
            panic!("two SOA queries to the primary, at {asked:?}: {counters:?}");
        };
        // The links' latency, 0 to 100 ms (turmoil's default), moves each datagram, the second 9.9 s after the first
        // on some seeds: the backoff alone would be 15 s at least.
        assert!(
            (9 * SECOND..12 * SECOND).contains(&second.saturating_sub(first)),
            "the second SOA query {:?} after the first",
            second.saturating_sub(first)
        );
        let failed = counters.get("dedensd_authoritative_refreshes_total{result=failed}");
        let accepted = counters.get("dedensd_authoritative_notifies_total{outcome=accepted}");
        assert_eq!((failed, accepted), (Some(&2), Some(&FLOOD)), "{counters:?}");
    });
}

/// RFC 8945 §5.2.3: the primary's clock 600 s ahead for the first 10 s, past the fudge of 300 s (D205), it
/// answers the signed queries BADTIME, and the secondary transfers nothing; once the clocks agree, the zone, at its
/// next try: the third is due 50 s after the start at the latest (D215's backoff). The metric: `refreshes_total`
/// by result, `failed` at least 1 (a BADTIME is a failed try), `full` 1.
#[test]
fn rfc8945_s5_2_3_a_clock_past_the_fudge_is_badtime_and_no_transfer() {
    let key = Key::from_base64(
        format!("{}.", TSIG_KEY.name).parse().expect("a name"),
        TSIG_KEY.algorithm.parse().expect("hmac-sha256"),
        TSIG_KEY.secret,
    )
    .expect("a valid secret");
    let fixed = (EPOCH + 10 * SECOND).as_secs();
    seed::each(SEEDS, |seed| {
        let dir = state_dir();
        let zone = zone_dir(dir.path()).join("zone");
        let (signing, first) = (key.clone(), generation(1));
        let mut world = topology(dir.path(), secondary(PRIMARY, Some(key.clone())))
            .dedensd_at(PRIMARY, move || {
                let wall = wall_clock();
                let skewed: Clock = Arc::new(move || {
                    let now = wall();
                    if now < fixed { now + 600 } else { now }
                });
                let keys = Keyring::new([signing.clone()]).expect("one key");
                serving(&first, History::default(), Some(&signing)).with_keys(keys, skewed)
            })
            .duration(60 * SECOND)
            .build(seed);
        let asking = key.clone();
        world.client_at(ASIDE, async move |_| {
            let io = Sim::new(
                Rc::new(RefCell::new(Rng::new(seed, STREAM))),
                ASIDE,
                Trace::new(),
            );
            let refused =
                transfer::soa(&io, SocketAddr::new(PRIMARY, PORT), &apex(), Some(&asking)).await;
            assert!(
                matches!(
                    refused,
                    Err(TransferError::Stream(StreamError::Tsig {
                        error: ResponseError::Refused {
                            error: TsigError::BADTIME,
                            authenticated: true,
                        },
                        rcode: Rcode::NOTAUTH,
                    }))
                ),
                "{refused:?}"
            );
            Ok(())
        });
        world.client(async move |stub| {
            let start = Instant::now();
            while start.elapsed() < 9 * SECOND {
                let soa = Question::new(apex(), RecordType::SOA);
                assert_eq!(
                    ask(&stub, SECONDARY, soa).await?,
                    None,
                    "transferred while skewed"
                );
                sleep(SECOND).await;
            }
            assert!(!zone.exists(), "no zone written while skewed");
            let first = awaited(&stub, 1, (start, 55 * SECOND, SECOND)).await?;
            assert!(first.is_some(), "transferred once the clocks agree");
            Ok(())
        });
        let (_, counters) = world.run_counted().expect("the run passes its checks");
        let failed = counters.get("dedensd_authoritative_refreshes_total{result=failed}");
        let full = counters.get("dedensd_authoritative_refreshes_total{result=full}");
        assert!(failed.is_some_and(|failed| *failed >= 1), "{counters:?}");
        assert_eq!(full, Some(&1), "{counters:?}");
    });
}

/// D215: a secondary restarted while its primary is cut off serves the version its files keep, where without them
/// it would answer SERVFAIL until a transfer.
#[test]
fn rfc1034_s4_3_5_a_restarted_secondary_serves_the_zone_from_its_files() {
    seed::each(SEEDS, |seed| {
        let dir = state_dir();
        let mut world = topology(dir.path(), secondary(PRIMARY, None))
            .dedensd_at(PRIMARY, primary())
            .duration(20 * SECOND)
            .build(seed);
        let link = (Node::Host(PRIMARY), Node::Host(SECONDARY));
        world.fault(5 * SECOND, Fault::Partition(link.0, link.1));
        world.fault(6 * SECOND, Fault::Crash(Server::Authority(SECONDARY)));
        world.fault(7 * SECOND, Fault::Bounce(Server::Authority(SECONDARY)));
        world.client(async move |stub| {
            let start = Instant::now();
            let first = awaited(&stub, 1, (start, 4 * SECOND, TICK)).await?;
            assert!(first.is_some(), "the first generation transferred");
            sleep((7 * SECOND + TICK).saturating_sub(start.elapsed())).await;
            // The first query after the bounce: the files are read before it, no SERVFAIL window (D215).
            let soa = Question::new(apex(), RecordType::SOA);
            assert_eq!(
                ask(&stub, SECONDARY, soa).await?,
                Some(1),
                "read from its files"
            );
            Ok(())
        });
        world.run().expect("the run passes its checks");
    });
}
