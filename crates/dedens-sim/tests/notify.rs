//! `dedensd`'s serving loop taking a NOTIFY over UDP (RFC 1996, D217), sent by `dedens-net`'s NOTIFY client on
//! simulated time: a NOTIFY whose first sends a partition drops is sent again every 3 s (§3.6) and acknowledged once
//! the link is back; one never answered ends after its five sends, 15 s on.

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use dedens_net::notify::{Answered, NotifyError, Retries, notify};
use dedens_proto::{Name, Record, Ttl};
use dedens_server::{Action, Authoritative, Grant, Pipeline, Stage, ZoneAccess};
use dedens_sim::fault::{Fault, Node};
use dedens_sim::io::Sim;
use dedens_sim::seed::{self, Rng};
use dedens_sim::topology::Topology;
use dedens_sim::trace::Trace;
use dedens_zone::{Source, Zone};

use crate::util::SEEDS;

/// The step of the simulation.
const TICK: Duration = Duration::from_millis(10);

/// The zone of RFC 4035 Appendix A.
fn example() -> Arc<Zone> {
    let text =
        std::fs::read(dedens_testkit::path("zones/rfc4035_appendix_a.zone")).expect("the zone");
    let source = Source {
        name: "rfc4035_appendix_a.zone",
        text: &text,
        default_ttl: Some(Ttl::from_wire(3600)),
    };
    let mut include = |_: &str| Err("no $INCLUDE".to_owned());
    let apex: Name<'static> = "example.".parse().expect("a name");
    let loaded = Zone::load(apex, source, &mut include, &dedens_zone::Limits::default());
    Arc::new(loaded.expect("the zone loads").zone)
}

/// An authoritative stage serving `zone`, NOTIFY permitted from every address.
fn secondary(zone: &Arc<Zone>) -> Pipeline {
    let networks = [
        "0.0.0.0/0".parse().expect("a network"),
        "::/0".parse().expect("a network"),
    ];
    let access = ZoneAccess::default().with(Action::Notify, [Grant::new(networks, None)]);
    let stage = Authoritative::guarded([(Arc::clone(zone), access)]).expect("one zone");
    Pipeline::new(vec![Stage::Authoritative(stage)])
}

/// The client's link to `dedensd` cut from the start to `repaired`, if ever, the outcome of a NOTIFY of the zone's
/// SOA and when it came, for each seed.
fn notified(repaired: Option<Duration>, check: fn(Result<Answered, NotifyError>, Duration)) {
    let zone = example();
    seed::each(SEEDS, |seed| {
        let served = Arc::clone(&zone);
        let mut world = Topology::new()
            .resolver(move |_| secondary(&served))
            .dedensd()
            .tick(TICK)
            .build(seed);
        let link = (Node::Client(0), Node::Resolver);
        world.fault(Duration::ZERO, Fault::Partition(link.0, link.1));
        if let Some(repaired) = repaired {
            world.fault(repaired, Fault::Repair(link.0, link.1));
        }
        let resolver = world.resolver;
        let soa: Record<'static> = zone.soa_record();
        world.client(async move |_| {
            let host = turmoil::lookup("client-0");
            let io = Sim::new(Rc::new(RefCell::new(Rng::new(seed, 9))), host, Trace::new());
            let start = tokio::time::Instant::now();
            let outcome = notify(&io, resolver, &soa, None, Retries::default()).await;
            check(outcome, start.elapsed());
            Ok(())
        });
        world.run().expect("the run passes its checks");
    });
}

/// RFC 1996 §3.6: the sends at 0 s and 3 s are dropped, the one at 6 s acknowledged.
#[test]
fn rfc1996_s3_6_a_notify_lost_is_sent_again_until_acknowledged() {
    notified(Some(Duration::from_secs(4)), |outcome, elapsed| {
        assert!(matches!(outcome, Ok(Answered::Acknowledged)), "{outcome:?}");
        assert!(
            elapsed >= Duration::from_secs(6) && elapsed < Duration::from_secs(9),
            "{elapsed:?}"
        );
    });
}

/// RFC 1996 §3.6: a NOTIFY never answered ends after its five sends, each waited for 3 s.
#[test]
fn rfc1996_s3_6_a_notify_never_answered_ends_after_its_sends() {
    notified(None, |outcome, elapsed| {
        assert!(
            matches!(outcome, Err(NotifyError::Unanswered(None))),
            "{outcome:?}"
        );
        assert!(
            elapsed >= Duration::from_secs(15) && elapsed < Duration::from_secs(16),
            "{elapsed:?}"
        );
    });
}
