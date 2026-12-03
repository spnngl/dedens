//! The secondary zones as the simulator runs them (D219): the secondaries' task of the process ([`super::run`]) and
//! the serving loops of a plain listener, on one simulated host. Where the process hands each version to the thread
//! reloading, which builds the whole configuration again, this rebuilds an `authoritative` stage of the secondary
//! zones alone, as `config::authoritative` builds it: the zones with a version, the others answered SERVFAIL. The
//! zones kept in files are read first, as the start reads them (D215).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::pin::pin;
use std::sync::Arc;

use anyhow::bail;
use dedens_net::io::Io;
use dedens_net::tls::Trust;
use dedens_proto::Name;
use dedens_server::{Authoritative, Pipeline, Stage, ZoneAccess};
use dedens_zone::Zone;
use futures_util::future::{Either, join, select};

use super::{Command, Primary, Restored, Secondary};
use crate::SimulatedZone;
use crate::reload::Current;
use crate::rollover::Wake;

/// A secondary zone served: its version, if any, and its access lists.
struct Served {
    version: Option<Arc<Zone>>,
    access: ZoneAccess,
}

/// Serves `zones` on `udp` and `tcp`, transferred from their primaries and kept in `state_dir`, until a version
/// cannot be served.
///
/// # Errors
///
/// Two zones of the same apex.
pub(crate) async fn serve<N: Io>(
    io: N,
    (udp, tcp): (N::Udp, N::Listener),
    state_dir: PathBuf,
    zones: Vec<SimulatedZone>,
) -> anyhow::Result<()> {
    let mut served = BTreeMap::new();
    let mut secondaries = Vec::with_capacity(zones.len());
    for SimulatedZone {
        apex,
        primaries,
        access,
    } in zones
    {
        let primaries = (primaries.into_iter())
            .map(|(address, key)| Primary { address, key })
            .collect();
        secondaries.push(Secondary {
            apex: apex.clone(),
            primaries,
        });
        let version = None;
        if served
            .insert(apex.clone(), Served { version, access })
            .is_some()
        {
            bail!("secondary zone {apex} given twice");
        }
    }
    // As `main` reads them before its listeners start: the first query is answered from the files.
    let restored = Restored::read(&io, &secondaries, &state_dir);
    for (apex, version) in restored.versions() {
        if let Some(zone) = served.get_mut(apex) {
            zone.version = Some(Arc::clone(version));
        }
    }
    let current = Arc::new(Current::new(pipeline(&served)?));
    let (commands, received) = flume::unbounded();
    commands
        .send(Command::Configure(secondaries))
        .map_err(|_| anyhow::anyhow!("the commands' receiver is held here"))?;
    let notified = current.notifies().receiver.clone();
    let (wakes, woken) = flume::unbounded();
    let serving =
        crate::serve::simulated(io.clone(), udp, tcp, Arc::clone(&current), Trust::default());
    let refreshing = super::run(io, (state_dir, restored), (received, notified), wakes);
    let following = pin!(async {
        while let Ok(wake) = woken.recv_async().await {
            if let Wake::Zone(apex, version) = wake
                && let Some(zone) = served.get_mut(&apex)
            {
                zone.version = version;
                current.replace(pipeline(&served)?);
            }
        }
        anyhow::Ok(())
    });
    let result = match select(pin!(join(serving, refreshing)), following).await {
        Either::Left(_) => Ok(()),
        Either::Right((result, _)) => result,
    };
    drop(commands);
    result
}

/// The pipeline of the `authoritative` stage of `served`.
fn pipeline(served: &BTreeMap<Name<'static>, Served>) -> anyhow::Result<Pipeline> {
    let held = (served.values()).filter_map(|zone| {
        (zone.version.as_ref()).map(|version| (Arc::clone(version), zone.access.clone()))
    });
    let unavailable = (served.iter())
        .filter(|(_, zone)| zone.version.is_none())
        .map(|(apex, zone)| (apex.clone(), zone.access.clone()));
    let stage = Authoritative::guarded(held)?.with_unavailable(unavailable)?;
    Ok(Pipeline::new(vec![Stage::Authoritative(stage)]))
}
