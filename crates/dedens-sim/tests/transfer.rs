//! `dedensd`'s serving loop sending a zone transfer (D214): the AXFR of the captured root zone (RFC 5936 §2.2), 86
//! messages, read by `dedens-net`'s transfer client (D210) over a TCP connection with the seed's latencies, by a
//! client that reads as fast as it can and by one that pauses before each message. Each gets the zone whole: the
//! loop makes a message when its writer has room, whatever the pace of the reader.
//!
//! Then a flood of AXFR requests whose clients read nothing (RFC 9103 §6.3.3, D214): the transfers at once are
//! bounded per client and in all, past them a request is answered SERVFAIL, and a transfer whose reader reads
//! nothing is cut when a write waits `TCP_WRITE`, its place given back.

use std::cell::Cell;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::rc::Rc;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use dedens_net::transfer::stream::{Asked, Reader, Step as Read};
use dedens_net::transfer::{self, Limits, Transfer};
use dedens_proto::{Message, Name, Question, Rcode, RecordType, Ttl};
use dedens_server::{Action, Authoritative, Grant, Pipeline, Stage, TRANSFERS_TOTAL, ZoneAccess};
use dedens_sim::client::Carrier;
use dedens_sim::topology::Topology;
use dedens_sim::{framing, seed};
use dedens_zone::{Source, Zone};
use tokio::time::{Instant, sleep};
use turmoil::net::TcpStream;

use crate::util::{SECOND, answered};

/// The ID of the request.
const ID: u16 = 0x0b0e;

/// The seed of `just check`, one of D133's five: the root zone's 86 messages, read by two readers then flooded, take
/// 1.6 s a seed in a debug build, within the family's budget of 2 s (D164, D202). `DEDENS_SIM_SEED` and `DEDENS_SIM_RUNS` replace it.
const SEEDS: &[u64] = &[42];

/// The seeds of the flood, whose timing the seed moves: the family's budget holds them (D164, D202).
const FLOOD_SEEDS: &[u64] = &[42, 7, 2026];

/// The step of the simulation, and the pause of the slow reader before each message: the 86 messages take it 8.6 s,
/// within `TCP_WRITE` (10 s) for each.
const TICK: Duration = Duration::from_millis(10);
const PAUSE: Duration = Duration::from_millis(100);

/// The captured root zone, loaded once for the family: seconds in a debug build.
static ROOT: LazyLock<Arc<Zone>> = LazyLock::new(root);

/// The captured root zone, records without a TTL at `dedensd`'s 3600 seconds (D208).
fn root() -> Arc<Zone> {
    let text =
        std::fs::read(dedens_testkit::path("authoritative/zones/root.zone")).expect("the zone");
    let source = Source {
        name: "root.zone",
        text: &text,
        default_ttl: Some(Ttl::from_wire(3600)),
    };
    let mut include = |_: &str| Err("no $INCLUDE".to_owned());
    let loaded = Zone::load(
        Name::root(),
        source,
        &mut include,
        &dedens_zone::Limits::default(),
    );
    Arc::new(loaded.expect("the zone loads").zone)
}

/// An authoritative stage serving `zone`, its transfers open to every client.
fn primary(zone: &Arc<Zone>) -> Pipeline {
    let networks = [
        "0.0.0.0/0".parse().expect("a network"),
        "::/0".parse().expect("a network"),
    ];
    let access = ZoneAccess::default().with(Action::Transfer, [Grant::new(networks, None)]);
    let stage = Authoritative::guarded([(Arc::clone(zone), access)]).expect("one zone");
    Pipeline::new(vec![Stage::Authoritative(stage)])
}

#[test]
fn rfc5936_2_2_the_root_zone_is_transferred_whole_to_a_fast_and_a_slow_reader() {
    let zone = Arc::clone(&ROOT);
    seed::each(SEEDS, |seed| {
        let served = Arc::clone(&zone);
        let mut world = dedens_sim::topology::Topology::new()
            .resolver(move |_| primary(&served))
            .dedensd()
            .tick(TICK)
            .build(seed);
        let resolver = world.resolver;
        for pause in [Duration::ZERO, PAUSE] {
            let records = zone.record_count();
            world.client(async move |_| {
                let mut stream = turmoil::net::TcpStream::connect(resolver).await?;
                let request = transfer::query(&Name::root(), RecordType::AXFR, None, ID);
                framing::write(&mut stream, &request).await?;
                let asked = Asked::Axfr(None);
                let mut reader = Reader::new(Name::root(), ID, asked, None, &Limits::default());
                let transfer = loop {
                    tokio::time::sleep(pause).await;
                    let message = framing::read(&mut stream).await?;
                    match reader.message(&message, 0)? {
                        Read::More(more) => reader = more,
                        Read::Done(transfer) => break transfer,
                    }
                };
                let Transfer::Full(loaded) = transfer else {
                    return Err(format!("not the whole zone: {transfer:?}").into());
                };
                assert_eq!(loaded.zone.record_count(), records);
                Ok(())
            });
        }
        world.run().expect("the run passes its checks");
    });
}

/// The hosts of the flood, two transfers each: `TRANSFERS` (10) in all, `TRANSFERS_PER_CLIENT` (2) each.
const FLOODERS: [IpAddr; 5] = [
    IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
    IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)),
    IpAddr::V4(Ipv4Addr::new(198, 51, 100, 3)),
    IpAddr::V4(Ipv4Addr::new(198, 51, 100, 4)),
    IpAddr::V4(Ipv4Addr::new(198, 51, 100, 5)),
];

/// A client outside the flood, past the transfers at once, then after them.
const LATE: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9));

/// The response opening the AXFR of the root that `resolver` sends over a new connection, the connection kept.
async fn axfr(resolver: SocketAddr) -> turmoil::Result<(TcpStream, Message<'static>)> {
    let mut stream = TcpStream::connect(resolver).await?;
    framing::write(
        &mut stream,
        &transfer::query(&Name::root(), RecordType::AXFR, None, ID),
    )
    .await?;
    let wire = framing::read(&mut stream).await?;
    let message = Message::decode(&wire)?.message.into_owned();
    Ok((stream, message))
}

/// How soon the late client asks again once the transfers are due to be cut.
const PROBE: Duration = Duration::from_millis(100);

/// The bound: `TRANSFERS_PER_CLIENT` (2) and `TRANSFERS` (10) at once, a write waiting at most `TCP_WRITE` (10 s)
/// (D214). The flood: the first client starts two AXFRs and asks a third at once, while the four others sleep, so
/// that only its own bound can refuse it; then each of the four starts two and reads nothing past the first
/// message, as the first. The answers: SERVFAIL to the third request of the first client and, the ten transfers
/// running, to a request of another client, the UDP queries of that client answered meanwhile; asked again every
/// [`PROBE`] from 9 s after the first transfer opened, that client gets its AXFR, the zone whole, 10 s to 10.5 s after
/// it opened, the `TCP_WRITE` after the first stalled write: no sooner, no later. The metric: `TRANSFERS_TOTAL` by
/// outcome, `limited` 2 and the requests of the late client refused before the cut, `cut` 10, `done` 1.
#[test]
fn rfc9103_6_3_3_a_flood_of_stalled_transfers_is_bounded_and_cut() {
    let soa = Question::new(Name::root(), RecordType::SOA);
    let expected = answered(&ROOT, &soa);
    let records = ROOT.record_count();
    seed::each(FLOOD_SEEDS, |seed| {
        // When the first client's first transfer opened, from the start of its host (every host's clock advances
        // together, but their `Instant`s differ), for the late client, and how many of its requests were refused.
        let opened = Rc::new(Cell::new(None::<Duration>));
        let probed = Rc::new(Cell::new(0_u64));
        let mut world = Topology::new()
            .resolver(|_| primary(&ROOT))
            .dedensd()
            .expecting(expected.clone())
            .tick(TICK)
            // Eight writes unread of 64 KiB at most, under half the zone's 86 messages, hold the writer: a reader
            // reading nothing stalls its transfer.
            .tcp_capacity(8)
            .duration(Duration::from_secs(30))
            .build(seed);
        let resolver = world.resolver;
        for (index, flooder) in FLOODERS.into_iter().enumerate() {
            let first_opened = Rc::clone(&opened);
            world.client_at(flooder, async move |_| {
                let launched = Instant::now();
                if index > 0 {
                    // The first client's third request meets two transfers running: only its own bound refuses it.
                    sleep(SECOND).await;
                }
                let (_first, opened) = axfr(resolver).await?;
                if index == 0 {
                    first_opened.set(Some(launched.elapsed()));
                }
                let (_second, also) = axfr(resolver).await?;
                assert_eq!(
                    (opened.header.rcode, also.header.rcode),
                    (Rcode::NOERROR, Rcode::NOERROR)
                );
                if index == 0 {
                    let (_, third) = axfr(resolver).await?;
                    assert_eq!(
                        third.header.rcode,
                        Rcode::SERVFAIL,
                        "a third transfer of one client"
                    );
                }
                // Held unread past the cut: a transfer ends by the server's bound, not the reader's leaving.
                sleep(20 * SECOND).await;
                Ok(())
            });
        }
        let soa = soa.clone();
        let refused_before = Rc::clone(&probed);
        world.client_at(LATE, async move |stub| {
            let launched = Instant::now();
            sleep(2 * SECOND).await;
            let (_, refused) = axfr(resolver).await?;
            assert_eq!(
                refused.header.rcode,
                Rcode::SERVFAIL,
                "an eleventh transfer at once"
            );
            stub.expect(soa, Carrier::Udp).await?;
            let first = opened.get().expect("the first transfer opened");
            sleep((first + 9 * SECOND).saturating_sub(launched.elapsed())).await;
            let (mut stream, mut message) = loop {
                let (stream, message) = axfr(resolver).await?;
                if message.header.rcode != Rcode::SERVFAIL {
                    break (stream, message);
                }
                refused_before.set(refused_before.get() + 1);
                sleep(PROBE).await;
            };
            let freed = launched.elapsed().saturating_sub(first);
            assert!(
                (10 * SECOND..10 * SECOND + SECOND / 2).contains(&freed),
                "a place free {freed:?} after the first transfer opened"
            );
            let (mut read, mut soas) = (0, 0);
            loop {
                assert_eq!(message.header.rcode, Rcode::NOERROR);
                read += message.answer.len();
                soas += (message.answer.iter())
                    .filter(|record| record.rtype() == RecordType::SOA)
                    .count();
                if soas == 2 {
                    break;
                }
                let wire = framing::read(&mut stream).await?;
                message = Message::decode(&wire)?.message.into_owned();
            }
            // The SOA opens and closes the stream.
            assert_eq!(read, records + 1, "the zone whole");
            Ok(())
        });
        let (_, counters) = world.run_counted().expect("the run passes its checks");
        let limited = 2 + probed.get();
        let outcomes = [("limited", limited), ("cut", 10), ("done", 1)].map(|(outcome, count)| {
            let name = format!("{TRANSFERS_TOTAL}{{outcome={outcome},type=axfr}}");
            (counters.get(&name).copied(), count)
        });
        for (counted, count) in outcomes {
            assert_eq!(counted, Some(count), "{counters:?}");
        }
    });
}
