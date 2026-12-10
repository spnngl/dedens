//! The zones of the `authoritative` stage, kept across reloads (D208).
//!
//! A zone is loaded again only when its file, or a file it includes, changed, as the lists are (D120's [`Stamp`]).
//! Once the server serves, a zone whose files fail to load keeps its last version (D55), the error logged and
//! counted; before, at the start, the failure fails the start. A zone that takes updates has a directory in
//! `state_dir`, which a load restores it from and each update saves it in (D216, [`crate::updates`]).
//!
//! A zone loaded again keeps the changes from its last version, `Zone::diff`, which IXFR answers from (D214): in
//! memory, lost to a restart.
//!
//! The last version of the cluster domain the Kubernetes source built is held here too (D227), as a secondary zone's
//! is: each reading serves it.

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Weak};
use std::time::Instant;

use anyhow::{Context as _, anyhow, ensure};
use dedens_kubernetes::Label;
use dedens_proto::{Name, Rcode, Ttl, Update};
use dedens_server::{Cluster, History, Pods};
use dedens_zone::journal::Journal;
use dedens_zone::{Include, Limits, Rejection, Source, Zone};

use crate::kubernetes::{Built, Slot};
use crate::lists::Stamp;
use crate::updates::{self, Restored};

/// The most bytes a zone file, or a file it includes, holds: 1 GiB (2³⁰), the most RDATA a zone may hold
/// (`dedens_zone::Limits::rdata_bytes`). The text is read whole before it is parsed, so a bound on it is a bound on
/// that memory: the file's size is checked before it is read, and the buffer is that size. The files open at once
/// are the zone file and the chain of `$INCLUDE`s below it, [`Limits::include_depth`] deep. Knot
/// (`zs_set_input_file`, `src/libzscanner/scanner.rl`), NSD (`zonec_read`, `zonec.c`) and BIND (`isc_lex_openfile`,
/// `lib/isc/lex.c`) read the file as a stream, with no bound.
pub(crate) const MAX_ZONE_FILE_BYTES: u64 = 1 << 30;

/// The TTL of a record before any `$TTL` or TTL of its own (RFC 2308 §4): 3600 seconds, Knot's `default-ttl`
/// (`src/knot/conf/schema.c`) and NSD's `DEFAULT_TTL` (`dns.h`); the answers they gave from the zones of
/// `testdata/authoritative/` were captured with it. BIND takes the SOA's minimum, with a warning.
const DEFAULT_TTL: Ttl = Ttl::from_wire(3600);

/// Loads counted by result, `ok` or `error`.
const LOADS: &str = "dedensd_authoritative_loads_total";
/// The SOA serial of each zone served, by `zone`.
const SERIAL: &str = "dedensd_authoritative_serial";
/// The zones served.
const ZONES: &str = "dedensd_authoritative_zones";
/// Updates counted by result: `changed`, `unchanged` (none to make, RFC 2136 §3.4.2.7), `prerequisite` (one not
/// met, §3.2: the check of a client that uses them, traffic as usual), `refused` (a change the zone cannot
/// take) or `failed` (not saved, §3.4.2.1).
const UPDATES: &str = "dedensd_authoritative_updates_total";

/// Describes the metrics of the zones.
pub(crate) fn describe() {
    metrics::describe_counter!(
        LOADS,
        "Zone loads of the authoritative stage, by result: ok, or error (the zone keeps its last version) (D208)."
    );
    metrics::describe_gauge!(
        SERIAL,
        "The SOA serial of each zone the authoritative stage serves, by zone (D208)."
    );
    metrics::describe_gauge!(ZONES, "The zones the authoritative stage serves (D208).");
    metrics::describe_counter!(
        UPDATES,
        "Updates of the zones of the authoritative stage, by result: changed, unchanged, prerequisite (one not met), \
         refused (a change the zone cannot take), or failed (not saved) (D216)."
    );
}

/// The files a load read, with their stamps: the zone file, then each it includes, a link it followed as well as
/// its target. `None` for a file that could not be read, whatever the cause: it is tried again at each load.
type Files = Vec<(PathBuf, Option<Stamp>)>;

/// Where a zone's updates are kept (D216), and whether it takes any: what an update saved there is restored at a
/// load whatever the access lists say now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct State {
    /// Its directory in `state_dir`.
    pub(crate) dir: PathBuf,
    /// Whether its `update` list permits any client.
    pub(crate) updatable: bool,
}

/// A zone loaded, and what tells whether its files changed since.
#[derive(Debug)]
struct Kept {
    /// The last version: the one loaded, or the last update made on it.
    zone: Arc<Zone>,
    /// The changes that led to `zone` while the server ran.
    history: History,
    /// Every version of the zone [`Held::zone`] handed out, while a pipeline or an update waiting holds it: an
    /// UPDATE is made on the last version, whichever of them its client was admitted by (D216). Those nothing holds
    /// any more are dropped as a version is handed out or loaded.
    served: Vec<Weak<Zone>>,
    /// The files read.
    files: Files,
    /// The files a later load that failed read: while they are unchanged, loading again would fail the same, and the
    /// last version is served without trying.
    failed: Option<Files>,
    /// Whether the reading under way used it: what is not is dropped at its end.
    used: bool,
    /// Where it is kept (D216).
    state: State,
    /// Its journal there, once opened.
    journal: Option<Journal>,
    /// The directory whose saved zone and journal the zone file replaced, to be removed: only a reading that ends
    /// confirms it, for a reading that fails leaves the versions of before served, and an update saves anew
    /// ([`Held::update`]). It is the directory of the reading that replaced them, not [`Kept::state`], which a
    /// later reading may change.
    discard: Option<PathBuf>,
}

/// The version of a secondary zone the secondaries' thread gave last (D215).
#[derive(Debug)]
struct Version {
    zone: Arc<Zone>,
    /// Whether the reading under way used it: what is not is dropped at its end.
    used: bool,
}

/// The last version of the cluster domain the Kubernetes source built (D227).
#[derive(Debug)]
struct Generated {
    built: Built,
    /// What its names the zone does not hold answer, as the last reading's `pods` made it: `pods` is the
    /// configuration's, not the source's, so it applies at the reload that writes it.
    cluster: Option<(Pods, Arc<Cluster>)>,
    /// Whether no reading served it yet.
    fresh: bool,
    /// Whether the reading under way used it: what is not is dropped at its end.
    used: bool,
}

/// The zones loaded so far, by apex and file, the versions of the secondary zones, by apex, and the last version of
/// the cluster domain. Part of the [`Store`](crate::lists::Store).
#[derive(Debug, Default)]
pub(crate) struct Held {
    zones: HashMap<(Name<'static>, PathBuf), Kept>,
    secondaries: HashMap<Name<'static>, Version>,
    /// Where the Kubernetes source configured leaves its versions: one of a source no longer configured is not
    /// taken.
    slot: Option<Arc<Slot>>,
    generated: Option<Generated>,
    /// Whether the server serves: a zone failing to load keeps its last version then.
    serving: bool,
    /// Whether the readings that follow are asked by an update: the zones held keep their version (D216).
    updating: bool,
}

impl Kept {
    /// The last version, handed out: it is of the lineage updates are routed by ([`Kept::served`]).
    fn hand_out(&mut self) -> Arc<Zone> {
        // Readings that keep failing add a version each: those nothing holds any more are not kept for them.
        self.served.retain(|version| version.strong_count() > 0);
        let last = Arc::downgrade(&self.zone);
        if !self
            .served
            .iter()
            .any(|version| Weak::ptr_eq(version, &last))
        {
            self.served.push(last);
        }
        Arc::clone(&self.zone)
    }

    /// Whether `zone` is a version of this zone handed out.
    fn served(&self, zone: &Arc<Zone>) -> bool {
        let zone = Arc::downgrade(zone);
        self.served
            .iter()
            .any(|version| Weak::ptr_eq(version, &zone))
    }
}

impl Held {
    /// Starts a reading of the configuration: no zone is used yet.
    pub(crate) fn begin(&mut self) {
        for kept in self.zones.values_mut() {
            kept.used = false;
        }
        for version in self.secondaries.values_mut() {
            version.used = false;
        }
        if let Some(generated) = &mut self.generated {
            generated.used = false;
        }
    }

    /// Ends a reading that succeeded: the zones it did not use are dropped, and the gauges describe those kept.
    /// The series of a zone dropped stays in the recorder, which has no way to remove one: it reads 0.
    pub(crate) fn end(&mut self) {
        for ((apex, _), kept) in &self.zones {
            if !kept.used {
                metrics::gauge!(SERIAL, "zone" => apex.to_string()).set(0.0);
            }
        }
        for (apex, version) in &self.secondaries {
            if !version.used {
                metrics::gauge!(SERIAL, "zone" => apex.to_string()).set(0.0);
            }
        }
        if let Some(generated) = self.generated.take_if(|generated| !generated.used) {
            for (zone, _) in &generated.built.zones {
                metrics::gauge!(SERIAL, "zone" => zone.apex().to_string()).set(0.0);
            }
        }
        self.zones.retain(|_, kept| kept.used);
        self.secondaries.retain(|_, version| version.used);
        for ((apex, _), kept) in &mut self.zones {
            if let Some(dir) = kept.discard.take() {
                updates::discard(apex, &dir);
            }
        }
        let served = (self
            .zones
            .iter()
            .map(|((apex, _), kept)| (apex, &kept.zone)))
        .chain(
            self.secondaries
                .iter()
                .map(|(apex, version)| (apex, &version.zone)),
        )
        .chain(
            (self.generated.iter())
                .flat_map(|generated| &generated.built.zones)
                .map(|(zone, _)| (zone.apex(), zone)),
        );
        let mut count = 0_u32;
        for (apex, zone) in served {
            metrics::gauge!(SERIAL, "zone" => apex.to_string()).set(f64::from(zone.soa().serial));
            count += 1;
        }
        metrics::gauge!(ZONES).set(f64::from(count));
    }

    /// From now on, the versions left in `slot`, the Kubernetes source's, are taken, those of the source before
    /// ignored (D227).
    pub(crate) fn generating(&mut self, slot: Option<Arc<Slot>>) {
        self.slot = slot;
    }

    /// The slot of the source configured.
    #[cfg(test)]
    pub(crate) const fn slot(&self) -> Option<&Arc<Slot>> {
        self.slot.as_ref()
    }

    /// Takes the version the source left in its slot, the next reading serving it; `false` when it left none: a
    /// wake of a source no longer configured, or of a version a later one took.
    pub(crate) fn built(&mut self) -> bool {
        let Some(built) = self.slot.as_ref().and_then(|slot| slot.take()) else {
            return false;
        };
        self.generated = Some(Generated {
            built,
            cluster: None,
            fresh: true,
            used: false,
        });
        true
    }

    /// The zones of the last version of the cluster domain, with their changes: what the next source goes on from.
    pub(crate) fn last_generated(&self) -> Vec<(Arc<Zone>, History)> {
        (self.generated.iter())
            .flat_map(|generated| generated.built.zones.iter().cloned())
            .collect()
    }

    /// The zone of apex `apex` of the last version of the cluster domain, with its changes, and what the names of
    /// the cluster domain the zone does not hold answer, its pod names as `pods` says, when `apex` is the cluster
    /// domain; `None` before the first version.
    pub(crate) fn generated(
        &mut self,
        apex: &Name<'static>,
        pods: Pods,
    ) -> Option<(Arc<Zone>, History, Option<Arc<Cluster>>)> {
        let generated = self.generated.as_mut()?;
        let index = (generated.built.zones.iter()).position(|(zone, _)| zone.apex() == apex)?;
        generated.used = true;
        let (zone, history) = generated.built.zones.get(index)?.clone();
        let cluster = (index == 0).then(|| match &generated.cluster {
            Some((made, cluster)) if *made == pods => Arc::clone(cluster),
            _ => {
                let names = generated.built.namespaces.iter().map(Label::as_str);
                let cluster = Arc::new(Cluster::new(names, pods));
                generated.cluster = Some((pods, Arc::clone(&cluster)));
                cluster
            }
        });
        Some((zone, history, cluster))
    }

    /// Whether the reading that ended served a version of the cluster domain new to the readings: whether it was
    /// built from the three lists, and when the first change it holds was received.
    pub(crate) fn swapped(&mut self) -> Option<(bool, Instant)> {
        let generated = (self.generated.as_mut()).filter(|generated| generated.fresh)?;
        generated.fresh = false;
        Some((generated.built.synced, generated.built.since))
    }

    /// The version of the secondary zone of apex `apex` to serve, `None` while it has none (D215).
    pub(crate) fn secondary(&mut self, apex: &Name<'static>) -> Option<Arc<Zone>> {
        let version = self.secondaries.get_mut(apex)?;
        version.used = true;
        Some(Arc::clone(&version.zone))
    }

    /// Sets the version of the secondary zone of apex `apex`, as the secondaries' thread gave it: `None` once it
    /// expired. The next reading serves it.
    pub(crate) fn transferred(&mut self, apex: Name<'static>, zone: Option<Arc<Zone>>) {
        if let Some(zone) = zone {
            self.secondaries.insert(apex, Version { zone, used: false });
        } else {
            metrics::gauge!(SERIAL, "zone" => apex.to_string()).set(0.0);
            self.secondaries.remove(&apex);
        }
    }

    /// From now on, a zone failing to load keeps its last version: the server serves (D55).
    pub(crate) const fn serve(&mut self) {
        self.serving = true;
    }

    /// Sets whether the readings that follow are asked by an update (D216): each zone held keeps its version then,
    /// its files not looked at, so that a file edited without a signal (a SIGHUP) is not read for it, nor an update
    /// dropped by a serial ahead.
    pub(crate) const fn updating(&mut self, updating: bool) {
        self.updating = updating;
    }

    /// The zone of apex `apex` in the file at `path`: the one loaded before while none of its files changed, else
    /// loaded again; when that fails and the server serves, the last version. `state` is where it is kept: a load
    /// restores the version saved there, unless the file's serial is ahead (D216).
    ///
    /// # Errors
    ///
    /// A file that cannot be read, an `$INCLUDE` outside the directory of the zone file, a zone the loader refuses,
    /// and no version to keep: at the start, or a zone new to the configuration.
    pub(crate) fn zone(
        &mut self,
        apex: &Name<'static>,
        path: &Path,
        state: State,
    ) -> anyhow::Result<Arc<Zone>> {
        let key = (apex.clone(), path.to_owned());
        if let Some(kept) = self.zones.get_mut(&key) {
            if kept.state != state {
                kept.state = state.clone();
                kept.journal = None;
            }
            if self.updating || unchanged(&kept.files) {
                kept.used = true;
                return Ok(kept.hand_out());
            }
            // Neither is this load tried again, nor counted or logged: it failed, and nothing changed since.
            if self.serving && kept.failed.as_deref().is_some_and(unchanged) {
                tracing::debug!(zone = %apex, file = %path.display(), "zone files unchanged since a load failed");
                kept.used = true;
                return Ok(kept.hand_out());
            }
        }
        let file = path.display();
        let mut files = Files::new();
        let loaded = load(apex, path, MAX_ZONE_FILE_BYTES, &mut files);
        let restored = loaded.map(|zone| {
            let read = files.iter().map(|(path, _)| path.as_path());
            updates::restore(zone, read, &state.dir)
        });
        match restored {
            Ok(Restored {
                zone,
                journal,
                history: restored,
                replaced,
            }) => {
                metrics::counter!(LOADS, "result" => "ok").increment(1);
                tracing::info!(
                    zone = %apex,
                    %file,
                    serial = zone.soa().serial,
                    records = zone.record_count(),
                    "zone loaded"
                );
                // What this process held of the zone goes on while the zone file is not what replaced the versions
                // saved: else the history and the journal restored are all there is, none for a zone not kept.
                let (history, journal) = match self.zones.get_mut(&key) {
                    Some(kept) if !replaced => {
                        let history = changes(apex, &kept.zone, &zone, kept.history.clone());
                        (history, kept.journal.take().or(journal))
                    }
                    Some(_) => (History::default(), None),
                    None => (restored, journal),
                };
                let zone = Arc::new(zone);
                let discard = replaced.then(|| state.dir.clone());
                // The versions of before are still served, by the pipelines that have them: the lineage goes on.
                let mut served =
                    (self.zones.remove(&key)).map_or_else(Vec::new, |kept| kept.served);
                served.retain(|version| version.strong_count() > 0);
                served.push(Arc::downgrade(&zone));
                let kept = Kept {
                    zone: Arc::clone(&zone),
                    history,
                    served,
                    files,
                    failed: None,
                    used: true,
                    state,
                    journal,
                    discard,
                };
                self.zones.insert(key, kept);
                Ok(zone)
            }
            Err(error) => {
                metrics::counter!(LOADS, "result" => "error").increment(1);
                let Some(kept) = self.zones.get_mut(&key).filter(|_| self.serving) else {
                    return Err(error);
                };
                tracing::error!(
                    zone = %apex,
                    %file,
                    serial = kept.zone.soa().serial,
                    error = format!("{error:#}"),
                    "zone failed to load, serving its last version"
                );
                kept.failed = Some(files);
                kept.used = true;
                Ok(kept.hand_out())
            }
        }
    }

    /// The changes that led to the zone [`Held::zone`] returned last for `apex` and `path`.
    pub(crate) fn history(&self, apex: &Name<'static>, path: &Path) -> History {
        let key = (apex.clone(), path.to_owned());
        self.zones
            .get(&key)
            .map_or_else(History::default, |kept| kept.history.clone())
    }

    /// Makes `update` on the version held of the zone `served`, a version the pipeline that admitted it serves, of
    /// which the last is held (RFC 2136 §3), and saves the new one in the zone's directory before it is held (§3.5):
    /// served from the next reading. Whether it changed the zone, else the RCODE of the reply: NOTAUTH for a zone no
    /// longer served; REFUSED for one whose `update` list is empty now; the RCODE of a prerequisite not met or a change
    /// refused; SERVFAIL when the new version is not saved (§3.4.2.1).
    ///
    /// # Errors
    ///
    /// The RCODE of a reply other than NOERROR.
    pub(crate) fn update(
        &mut self,
        update: &Update<'_>,
        served: &Arc<Zone>,
    ) -> Result<bool, Rcode> {
        let found = (self.zones.iter_mut()).find(|(_, kept)| kept.served(served));
        let Some(((apex, _), kept)) = found else {
            return Err(Rcode::NOTAUTH);
        };
        let (State { dir, updatable }, journal) = (&kept.state, &mut kept.journal);
        if !*updatable {
            return Err(Rcode::REFUSED);
        }
        let result =
            |result: &'static str| metrics::counter!(UPDATES, "result" => result).increment(1);
        let updated = match kept.zone.update(update, &Limits::default()) {
            Ok(Some(updated)) => updated,
            Ok(None) => {
                result("unchanged");
                return Ok(false);
            }
            Err(rejection) => {
                result(match rejection {
                    Rejection::NameInUse(_)
                    | Rejection::NameNotInUse(_)
                    | Rejection::RrsetExists(..)
                    | Rejection::RrsetAbsent(..) => "prerequisite",
                    _ => "refused",
                });
                tracing::debug!(zone = %apex, %rejection, "update rejected");
                return Err(rejection.rcode());
            }
        };
        if let Err(error) = updates::save(dir, &updated, journal) {
            result("failed");
            tracing::error!(zone = %apex, dir = %dir.display(), error = format!("{error:#}"), "update not saved");
            // What is on disk is unknown: the journal is read again at the next.
            *journal = None;
            return Err(Rcode::SERVFAIL);
        }
        result("changed");
        kept.discard = None;
        let zone = updated.loaded.zone;
        tracing::info!(
            zone = %apex,
            from = kept.zone.soa().serial,
            serial = zone.soa().serial,
            records = zone.record_count(),
            "zone updated"
        );
        metrics::gauge!(SERIAL, "zone" => apex.to_string()).set(f64::from(zone.soa().serial));
        // The reading that follows finds the files unchanged and keeps this history: it ends at the new version,
        // so that an IXFR from the one before is answered with the update's changes (RFC 1995 §4, D216).
        kept.history = kept
            .history
            .clone()
            .with(updated.changeset, zone.record_count());
        kept.zone = Arc::new(zone);
        Ok(true)
    }
}

/// `history`, the changes that led to `old`, with those from `old` to `new`; `history` as it is when `new` is `old`
/// again (a file touched or rewritten the same); none when `new` is no next version of `old`, its serial not ahead:
/// an IXFR from before then gets the zone whole (RFC 1995 §4). A zone whose records changed and serial did not is the
/// publisher's mistake, which no secondary can follow (RFC 1034 §4.3.5): a warning.
pub(crate) fn changes(apex: &Name<'static>, old: &Zone, new: &Zone, history: History) -> History {
    if old == new {
        return history;
    }
    match Zone::diff(old, new) {
        Ok(changeset) => history.with(changeset, new.record_count()),
        Err(error) => {
            if old.soa().serial == new.soa().serial {
                tracing::warn!(zone = %apex, serial = new.soa().serial, "zone changed, its serial did not: secondaries keep the old one, IXFR history reset");
            } else {
                tracing::info!(zone = %apex, %error, "zone changed with no difference IXFR can send");
            }
            History::default()
        }
    }
}

/// Whether each of `files` is in the state it was read in, as its stamp shows: a file that no longer opens has
/// changed, unless it did not when read.
fn unchanged(files: &[(PathBuf, Option<Stamp>)]) -> bool {
    files.iter().all(|(path, stamp)| stamp_of(path) == *stamp)
}

/// A regular file at `path` opened for reading, a link followed. Opened without waiting: a FIFO in its place is
/// refused as not a file, not waited on for a writer (the model is `roots::open`, D128).
fn open(path: &Path) -> io::Result<File> {
    let mut options = File::options();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;

        use nix::fcntl::OFlag;
        options.custom_flags(OFlag::O_NONBLOCK.bits());
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not a regular file",
        ));
    }
    Ok(file)
}

/// The stamp of the regular file at `path`, `None` if there is none.
fn stamp_of(path: &Path) -> Option<Stamp> {
    open(path).and_then(|file| Stamp::of(&file)).ok()
}

/// The zone of apex `apex` in the file at `path`, each file read at most `max` bytes, the files read pushed with
/// their stamps on `files`, which a failure leaves with those read until then. An `$INCLUDE` names a file in the
/// directory of the zone file or below it (D208), its depth bounded by [`Limits::include_depth`].
fn load(apex: &Name<'static>, path: &Path, max: u64, files: &mut Files) -> anyhow::Result<Zone> {
    let text = read(path, max, files)?;
    let dir = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let inside = dir
        .canonicalize()
        .with_context(|| format!("reading `{}`", dir.display()))?;
    let mut include = |name: &str| -> Result<Vec<u8>, String> {
        // Resolved, links and `..` included, before it is compared: no way out of the directory. The check and
        // the open are two steps: a link swapped between them gets out (D208).
        let link = inside.join(name);
        let target = link.canonicalize().map_err(|error| {
            files.push((link.clone(), None));
            error.to_string()
        })?;
        // A link retargeted changes the file its path opens, which the stamp of its target does not show.
        if link != target {
            files.push((link.clone(), stamp_of(&link)));
        }
        if !target.starts_with(&inside) {
            return Err(format!(
                "outside `{}`, the directory of the zone file",
                inside.display()
            ));
        }
        read(&target, max, files).map_err(|error| format!("{error:#}"))
    };
    parse(apex, path, &text, &mut include)
}

/// The zone of apex `apex` a secondary keeps in the file at `path` (D215): read as a zone file is, with no
/// `$INCLUDE`, which the server never writes.
///
/// # Errors
///
/// A file that cannot be read, or a zone the loader refuses.
pub(crate) fn stored(apex: &Name<'static>, path: &Path) -> anyhow::Result<Zone> {
    let text = read(path, MAX_ZONE_FILE_BYTES, &mut Files::new())?;
    parse(apex, path, &text, &mut |_| {
        Err("a zone a secondary keeps has no $INCLUDE".to_owned())
    })
}

/// The zone of apex `apex` in `text`, read from `path`, its `$INCLUDE`s from `include`; its warnings logged.
fn parse(
    apex: &Name<'static>,
    path: &Path,
    text: &[u8],
    include: &mut Include<'_>,
) -> anyhow::Result<Zone> {
    let name = path.display().to_string();
    let source = Source {
        name: &name,
        text,
        default_ttl: Some(DEFAULT_TTL),
    };
    let loaded = Zone::load(apex.clone(), source, include, &Limits::default())
        .map_err(|report| anyhow!("{report}"))
        .with_context(|| format!("loading zone `{apex}`"))?;
    if !loaded.report.warnings.is_empty() {
        tracing::warn!(zone = %apex, report = %loaded.report, "zone loaded with warnings");
    }
    Ok(loaded.zone)
}

/// The bytes of the regular file at `path`, at most `max`: its size is checked before the file is read, and the
/// buffer is that size. Its stamp, taken before it is read, is pushed on `files` once it was read, `None` when
/// any step failed: a read that failed for a reason of the moment, as an I/O error or a file that changed under
/// it, must not make the zone skipped until the file changes.
fn read(path: &Path, max: u64, files: &mut Files) -> anyhow::Result<Vec<u8>> {
    let reading = || format!("reading `{}`", path.display());
    let read = || {
        let file = open(path).with_context(reading)?;
        let stamp = Stamp::of(&file).with_context(reading)?;
        let len = file.metadata().with_context(reading)?.len();
        ensure!(len <= max, "`{}` is over {max} bytes", path.display());
        let mut text = Vec::with_capacity(usize::try_from(len).with_context(reading)?);
        // The file may have grown since: the bound holds for what is read.
        file.take(max.saturating_add(1))
            .read_to_end(&mut text)
            .with_context(reading)?;
        ensure!(
            u64::try_from(text.len()).is_ok_and(|len| len <= max),
            "`{}` is over {max} bytes",
            path.display()
        );
        anyhow::Ok((text, stamp))
    };
    let read = read();
    files.push((path.to_owned(), read.as_ref().ok().map(|(_, stamp)| *stamp)));
    read.map(|(text, _)| text)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::fs;

    use dedens_proto::{Message, Opcode, Question, Record, RecordType, Serial};
    use dedens_zone::journal::{Journal, JournalLimits};
    use metrics_util::debugging::{DebugValue, DebuggingRecorder};

    use super::*;
    use crate::updates::tests::adding;

    /// The zone of RFC 1035 §5.3, its mailboxes in the file it includes, both from `testdata/zones/`.
    pub(crate) fn isi(dir: &Path) -> PathBuf {
        let zones = dedens_testkit::path("zones");
        let text = fs::read_to_string(zones.join("rfc1035_isi.zone")).unwrap();
        let text = text.replace("<SUBSYS>ISI-MAILBOXES.TXT", "mailboxes.zone");
        let path = dir.join("isi.zone");
        fs::write(&path, text).unwrap();
        fs::copy(
            zones.join("rfc1035_isi_mailboxes.zone"),
            dir.join("mailboxes.zone"),
        )
        .unwrap();
        path
    }

    pub(crate) fn apex() -> Name<'static> {
        "ISI.EDU.".parse().unwrap()
    }

    /// Where the zone is kept in `dir`, taking updates.
    pub(crate) fn kept(dir: &Path) -> State {
        State {
            dir: dir.to_owned(),
            updatable: true,
        }
    }

    /// Where the zone of the file at `path` is kept, for a test that updates none: beside it.
    fn plain(path: &Path) -> State {
        kept(&path.with_file_name("state"))
    }

    /// D216: an update is saved in the zone's directory and held, a load restores it, even beside a zone file of the
    /// same serial and whether the zone takes updates now, and the zone file with its serial ahead replaces it, and
    /// what was saved with it.
    #[test]
    fn an_update_is_restored_until_the_zone_file_is_ahead() {
        let dir = tempfile::tempdir().unwrap();
        let (path, state) = (isi(dir.path()), dir.path().join("state"));
        let name: Name<'static> = "NEW.ISI.EDU.".parse().unwrap();
        let update = adding("NEW.ISI.EDU.");
        let mut held = Held::default();
        let first = held.zone(&apex(), &path, kept(&state)).unwrap();
        assert_eq!(held.update(&update, &first), Ok(true));
        assert_eq!(held.update(&update, &first), Ok(false), "made already");
        let updated = held.zone(&apex(), &path, kept(&state)).unwrap();
        assert_eq!(updated.soa().serial, first.soa().serial + 1);
        assert!(updated.node(&name).is_some());
        assert!(state.join("journal").exists());
        // The update is the history's last changeset, so that an IXFR from the serial before gets it, whether the
        // reading that follows finds the files unchanged or a restart reads the journal.
        let history = held.history(&apex(), &path);
        assert_eq!((history.len(), history.tip()), (1, Some(Serial::new(21))));
        let mut restarted = Held::default();
        let restored = restarted.zone(&apex(), &path, kept(&state));
        assert!(restored.unwrap() == updated, "restored");
        let history = restarted.history(&apex(), &path);
        assert_eq!((history.len(), history.tip()), (1, Some(Serial::new(21))));
        // A zone whose list does not permit updates serves what they made all the same, and takes no more.
        let closed = State {
            dir: state.clone(),
            updatable: false,
        };
        let mut held = Held::default();
        let restored = held.zone(&apex(), &path, closed).unwrap();
        assert!(restored == updated, "restored without the list");
        assert_eq!(held.update(&update, &restored), Err(Rcode::REFUSED));
        let text = fs::read_to_string(&path).unwrap();
        fs::write(&path, text.replace(" 20 ", " 21 ")).unwrap();
        let level = Held::default().zone(&apex(), &path, kept(&state));
        assert!(level.unwrap() == updated, "the zone file level");
        assert!(state.join("zone").exists() && state.join("journal").exists());
        fs::write(&path, text.replace(" 20 ", " 22 ")).unwrap();
        let mut held = Held::default();
        let edited = held.zone(&apex(), &path, kept(&state)).unwrap();
        assert_eq!(edited.soa().serial, 22);
        assert!(edited.node(&name).is_none(), "the update dropped");
        assert!(
            state.join("zone").exists(),
            "what it saved kept until the reading ends"
        );
        held.end();
        assert!(!state.join("zone").exists(), "what it saved too");
        assert!(!state.join("journal").exists());
    }

    /// D216: a reading that failed after it loaded a zone file whose serial is ahead of the updates, the file the
    /// same as the one before, leaves the version of before served and what was saved with it: an update of it is
    /// made, and saved, where an end of the reading would have removed what was saved.
    #[test]
    fn a_reading_that_failed_keeps_what_is_saved_and_the_versions_served() {
        let dir = tempfile::tempdir().unwrap();
        let (path, state) = (isi(dir.path()), dir.path().join("state"));
        let mut held = Held::default();
        held.begin();
        let first = held.zone(&apex(), &path, kept(&state)).unwrap();
        held.end();
        assert_eq!(held.update(&adding("A.ISI.EDU."), &first), Ok(true));
        let text = fs::read_to_string(&path).unwrap();
        fs::write(&path, text.replace(" 20 ", " 30 ")).unwrap();
        // The reading loads the file, then fails: it does not end.
        held.begin();
        let edited = held.zone(&apex(), &path, kept(&state)).unwrap();
        assert_eq!(edited.soa().serial, 30);
        assert!(state.join("zone").exists() && state.join("journal").exists());
        // The pipeline that still serves the version before is asked to update the zone.
        assert_eq!(held.update(&adding("B.ISI.EDU."), &first), Ok(true));
        held.begin();
        let again = held.zone(&apex(), &path, kept(&state)).unwrap();
        held.end();
        assert_eq!(again.soa().serial, 31);
        let saved = Held::default().zone(&apex(), &path, kept(&state)).unwrap();
        assert!(saved == again, "what is saved is the update, not removed");
    }

    /// D216: what a zone file ahead replaced is removed from the directory the reading that loaded it kept the zone
    /// in, whatever directory a later reading names: the one it names now is not touched.
    #[test]
    fn the_directory_the_zone_file_replaced_is_the_one_discarded() {
        let dir = tempfile::tempdir().unwrap();
        let (path, before, after) = (isi(dir.path()), dir.path().join("a"), dir.path().join("b"));
        let mut held = Held::default();
        held.begin();
        let first = held.zone(&apex(), &path, kept(&before)).unwrap();
        held.end();
        assert_eq!(held.update(&adding("A.ISI.EDU."), &first), Ok(true));
        let text = fs::read_to_string(&path).unwrap();
        fs::write(&path, text.replace(" 20 ", " 30 ")).unwrap();
        // The reading loads the file, then fails: it does not end. The next one names another directory.
        held.begin();
        held.zone(&apex(), &path, kept(&before)).unwrap();
        fs::create_dir_all(&after).unwrap();
        fs::write(after.join("zone"), "kept").unwrap();
        fs::write(after.join("journal"), "kept").unwrap();
        held.begin();
        held.zone(&apex(), &path, kept(&after)).unwrap();
        held.end();
        assert!(!before.join("zone").exists(), "what the file replaced");
        assert!(!before.join("journal").exists());
        assert!(after.join("zone").exists() && after.join("journal").exists());
    }

    /// D216: readings that keep failing do not accumulate the versions handed out that nothing holds any more.
    #[test]
    fn the_versions_nothing_holds_are_forgotten_as_they_are_handed_out() {
        let dir = tempfile::tempdir().unwrap();
        let (path, state) = (isi(dir.path()), dir.path().join("state"));
        let mut held = Held::default();
        let first = held.zone(&apex(), &path, kept(&state)).unwrap();
        let versions = |held: &Held| held.zones.values().next().unwrap().served.len();
        for (name, expected) in [("A.ISI.EDU.", 2), ("B.ISI.EDU.", 2), ("C.ISI.EDU.", 2)] {
            assert_eq!(held.update(&adding(name), &first), Ok(true));
            // A reading that fails does not end: no pipeline holds the version it hands out.
            held.begin();
            drop(held.zone(&apex(), &path, kept(&state)).unwrap());
            assert_eq!(versions(&held), expected, "{name}");
        }
    }

    /// D216: a zone file whose serial is ahead of the updates replaces them, and with them the history and the
    /// journal this process holds: a later update is saved in a journal of its own, that starts at the file's version.
    #[test]
    fn a_zone_file_ahead_resets_the_history_and_the_journal() {
        let dir = tempfile::tempdir().unwrap();
        let (path, state) = (isi(dir.path()), dir.path().join("state"));
        let mut held = Held::default();
        let first = held.zone(&apex(), &path, kept(&state)).unwrap();
        assert_eq!(held.update(&adding("A.ISI.EDU."), &first), Ok(true));
        assert_eq!(held.history(&apex(), &path).len(), 1);
        let text = fs::read_to_string(&path).unwrap();
        fs::write(&path, text.replace(" 20 ", " 30 ")).unwrap();
        let edited = held.zone(&apex(), &path, kept(&state)).unwrap();
        assert_eq!(edited.soa().serial, 30);
        assert!(held.history(&apex(), &path).is_empty(), "history reset");
        held.end();
        assert!(!state.join("journal").exists(), "journal removed");
        assert_eq!(held.update(&adding("B.ISI.EDU."), &edited), Ok(true));
        let journal = Journal::open(state.join("journal"), JournalLimits::default()).unwrap();
        assert_eq!(journal.len(), 1, "the old handle wrote nowhere");
        assert_eq!(journal.tip(), Some(Serial::new(31)));
        let history = held.history(&apex(), &path);
        assert_eq!((history.len(), history.tip()), (1, Some(Serial::new(31))));
    }

    /// D216, D215: a directory of a secondary the zone was, its `timers` there, serves no copy and is written no
    /// update: the zone file serves, and an update is SERVFAIL.
    #[test]
    fn a_secondarys_copy_is_neither_served_nor_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let (path, state) = (isi(dir.path()), dir.path().join("state"));
        let mut held = Held::default();
        let first = held.zone(&apex(), &path, kept(&state)).unwrap();
        assert_eq!(held.update(&adding("A.ISI.EDU."), &first), Ok(true));
        fs::write(state.join("timers"), "refreshed 1\nexpires 2\n").unwrap();
        let copy = fs::read(state.join("zone")).unwrap();
        let mut held = Held::default();
        let zone = held.zone(&apex(), &path, kept(&state)).unwrap();
        assert_eq!(zone.soa().serial, 20, "the zone file, not the copy");
        assert_eq!(
            held.update(&adding("B.ISI.EDU."), &zone),
            Err(Rcode::SERVFAIL)
        );
        assert_eq!(fs::read(state.join("zone")).unwrap(), copy);
    }

    /// D216: where a zone is kept, and whether it takes updates, are the configuration's of the last reading, the
    /// files unchanged: an update is saved in the directory it names, or REFUSED once the zone takes none.
    #[test]
    fn the_state_of_the_last_reading_is_the_one_an_update_is_saved_in() {
        let dir = tempfile::tempdir().unwrap();
        let (path, (before, after)) = (
            isi(dir.path()),
            (dir.path().join("a"), dir.path().join("b")),
        );
        let mut held = Held::default();
        let first = held.zone(&apex(), &path, kept(&before)).unwrap();
        assert_eq!(held.update(&adding("A.ISI.EDU."), &first), Ok(true));
        let moved = held.zone(&apex(), &path, kept(&after)).unwrap();
        assert_eq!(held.update(&adding("B.ISI.EDU."), &moved), Ok(true));
        assert!(after.join("zone").exists(), "saved where it is kept now");
        let journal = Journal::open(after.join("journal"), JournalLimits::default()).unwrap();
        assert_eq!(journal.len(), 1, "a journal of its own");
        let state = State {
            dir: after.clone(),
            updatable: false,
        };
        let closed = held.zone(&apex(), &path, state).unwrap();
        assert_eq!(
            held.update(&adding("C.ISI.EDU."), &closed),
            Err(Rcode::REFUSED)
        );
    }

    /// D216: an update is made on the zone the pipeline that admitted it serves, whatever else is held under the
    /// same apex, and whatever the reading under way used.
    #[test]
    fn an_update_goes_to_the_zone_the_pipeline_serves() {
        let (one, two) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (state, update) = (one.path().join("state"), adding("NEW.ISI.EDU."));
        let (first_file, second_file) = (isi(one.path()), isi(two.path()));
        let mut held = Held::default();
        held.begin();
        let first = held.zone(&apex(), &first_file, kept(&state)).unwrap();
        held.end();
        // A reading that failed after it read the zone from another file: both are held, both used.
        held.begin();
        let second = held.zone(&apex(), &second_file, kept(&state)).unwrap();
        held.zone(&apex(), &first_file, kept(&state)).unwrap();
        assert_eq!(held.update(&update, &first), Ok(true));
        let serials = |held: &Held| {
            let mut serials: Vec<_> = (held.zones.iter())
                .map(|((_, file), kept)| (file.clone(), kept.zone.soa().serial))
                .collect();
            serials.sort();
            serials
        };
        let mut expected = [(first_file.clone(), 21), (second_file.clone(), 20)];
        expected.sort();
        assert_eq!(serials(&held), expected);
        // A reading that did not use the zone, as one that failed leaves it, does not change what it serves.
        held.begin();
        assert_eq!(held.update(&update, &second), Ok(true));
        held.end();
        assert_eq!(held.update(&update, &first), Err(Rcode::NOTAUTH), "dropped");
    }

    /// D216: an update is made on the zone's last version whichever version its client was admitted by: two updates
    /// of a zone, a reading between them that kept the zone as it was, both of the pipeline that served the first
    /// version. The versions nothing holds any more are forgotten.
    #[test]
    fn an_update_goes_to_the_zone_whatever_version_its_pipeline_serves() {
        let dir = tempfile::tempdir().unwrap();
        let (path, state) = (isi(dir.path()), dir.path().join("state"));
        let mut held = Held::default();
        held.begin();
        let first = held.zone(&apex(), &path, kept(&state)).unwrap();
        held.end();
        assert_eq!(held.update(&adding("A.ISI.EDU."), &first), Ok(true));
        // The reading the update caused serves the version it made.
        held.begin();
        held.updating(true);
        let second = held.zone(&apex(), &path, kept(&state)).unwrap();
        held.end();
        held.updating(false);
        assert_eq!(second.soa().serial, 21);
        // The second update waited for the thread reloading, admitted by the pipeline that serves the first version.
        assert_eq!(held.update(&adding("B.ISI.EDU."), &first), Ok(true));
        assert_eq!(held.update(&adding("C.ISI.EDU."), &second), Ok(true));
        let versions = |held: &Held| held.zones.values().next().unwrap().served.len();
        assert_eq!(versions(&held), 2);
        drop((first, second));
        held.begin();
        let last = held.zone(&apex(), &path, kept(&state)).unwrap();
        held.end();
        assert_eq!((last.soa().serial, versions(&held)), (23, 1));
        // A load of the zone file ahead forgets the one nothing holds any more as well.
        drop(last);
        let text = fs::read_to_string(&path).unwrap();
        fs::write(&path, text.replace(" 20 ", " 30 ")).unwrap();
        held.begin();
        let loaded = held.zone(&apex(), &path, kept(&state)).unwrap();
        held.end();
        assert_eq!((loaded.soa().serial, versions(&held)), (30, 1));
    }

    /// D216: the zone saved is the commit point: a journal that cannot be written, here a directory, is dropped, and
    /// the update is made, the reply and the version a restart serves agreeing.
    #[test]
    fn a_journal_that_fails_does_not_fail_the_update() {
        let dir = tempfile::tempdir().unwrap();
        let (path, state) = (isi(dir.path()), dir.path().join("state"));
        fs::create_dir_all(state.join("journal")).unwrap();
        let mut held = Held::default();
        let first = held.zone(&apex(), &path, kept(&state)).unwrap();
        assert_eq!(held.update(&adding("NEW.ISI.EDU."), &first), Ok(true));
        let updated = held.zone(&apex(), &path, kept(&state)).unwrap();
        assert_eq!(updated.soa().serial, 21);
        let restored = Held::default().zone(&apex(), &path, kept(&state));
        assert!(restored.unwrap() == updated, "restored");
        // Nothing to clear it with: the journal is what it was, and the next update is made as well.
        assert!(state.join("journal").is_dir());
        assert_eq!(held.update(&adding("NEW2.ISI.EDU."), &first), Ok(true));
        assert_eq!(
            held.zone(&apex(), &path, kept(&state))
                .unwrap()
                .soa()
                .serial,
            22
        );
    }

    /// D216: the updates are counted by result, a prerequisite not met apart from a change refused, as the first is
    /// a client's check and the second a request the zone cannot take.
    #[test]
    fn the_updates_are_counted_by_result() {
        let dir = tempfile::tempdir().unwrap();
        let (path, state) = (isi(dir.path()), dir.path().join("state"));
        let mut held = Held::default();
        let zone = held.zone(&apex(), &path, kept(&state)).unwrap();
        // The name must not be in use: it is (RFC 2136 §2.4.5).
        let none = Record::from_wire(&[0, 0, 255, 0, 254, 0, 0, 0, 0, 0, 0])
            .unwrap()
            .0
            .record
            .into_owned();
        let mut message = Message::query(1, Question::new(apex(), RecordType::SOA));
        message.header.opcode = Opcode::UPDATE;
        message.answer.push(Record {
            name: apex(),
            ..none
        });
        let prerequisite = Update::read(message).unwrap();
        // The update of another zone.
        let mut message = Message::query(
            1,
            Question::new("OTHER.EDU.".parse().unwrap(), RecordType::SOA),
        );
        message.header.opcode = Opcode::UPDATE;
        let other = Update::read(message).unwrap();
        let recorder = DebuggingRecorder::new();
        metrics::with_local_recorder(&recorder, || {
            assert_eq!(held.update(&adding("NEW.ISI.EDU."), &zone), Ok(true));
            assert_eq!(held.update(&adding("NEW.ISI.EDU."), &zone), Ok(false));
            assert_eq!(held.update(&prerequisite, &zone), Err(Rcode::YXDOMAIN));
            assert_eq!(held.update(&other, &zone), Err(Rcode::NOTAUTH));
        });
        let mut counted: Vec<_> = recorder
            .snapshotter()
            .snapshot()
            .into_vec()
            .into_iter()
            .filter(|(key, ..)| key.key().name() == UPDATES)
            .map(|(key, _, _, value)| {
                let label = key.key().labels().next().unwrap();
                (
                    label.value().to_owned(),
                    matches!(value, DebugValue::Counter(1)),
                )
            })
            .collect();
        counted.sort_by(|a, b| a.0.cmp(&b.0));
        let once = |result: &str| (result.to_owned(), true);
        assert_eq!(
            counted,
            [
                once("changed"),
                once("prerequisite"),
                once("refused"),
                once("unchanged")
            ]
        );
    }

    /// D216 (RFC 2136 §3.4.2.1): an update not saved is not made: SERVFAIL, the version held and served the one
    /// before.
    #[test]
    fn an_update_not_saved_is_not_made() {
        let dir = tempfile::tempdir().unwrap();
        let (path, state) = (isi(dir.path()), dir.path().join("state"));
        // A file where the directory should be.
        fs::write(&state, "").unwrap();
        let mut held = Held::default();
        let first = held.zone(&apex(), &path, kept(&state)).unwrap();
        assert_eq!(
            held.update(&adding("NEW.ISI.EDU."), &first),
            Err(Rcode::SERVFAIL)
        );
        let again = held.zone(&apex(), &path, kept(&state)).unwrap();
        assert!(Arc::ptr_eq(&first, &again), "held unchanged");
        assert_eq!(again.soa().serial, 20);
    }

    /// A save the process died in the middle of leaves a `.part` file beside the zone, which a load never reads: the
    /// version before serves, and the next update goes through.
    #[test]
    fn a_torn_save_is_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let (path, state) = (isi(dir.path()), dir.path().join("state"));
        let mut held = Held::default();
        let first = held.zone(&apex(), &path, kept(&state)).unwrap();
        assert_eq!(held.update(&adding("NEW.ISI.EDU."), &first), Ok(true));
        let torn = state.join("zone.k3Ux9f.part");
        fs::write(&torn, "NEW2.ISI.EDU. 3600 IN A 10.0.0.2\nISI.EDU. 3600 IN").unwrap();
        let mut restarted = Held::default();
        let restored = restarted.zone(&apex(), &path, kept(&state)).unwrap();
        assert_eq!(restored.soa().serial, 21);
        assert!(restored.node(&"NEW.ISI.EDU.".parse().unwrap()).is_some());
        assert_eq!(
            restarted.update(&adding("NEW2.ISI.EDU."), &restored),
            Ok(true)
        );
        let again = Held::default().zone(&apex(), &path, kept(&state)).unwrap();
        assert_eq!(again.soa().serial, 22);
    }

    /// D216: a reload an update caused keeps the versions held, and reads no zone file: a file edited since, its
    /// serial ahead, does not drop an update answered; the next reading that is not one does read it.
    #[test]
    fn a_reading_an_update_asked_keeps_the_zones_held() {
        let dir = tempfile::tempdir().unwrap();
        let (path, state) = (isi(dir.path()), dir.path().join("state"));
        let mut held = Held::default();
        let first = held.zone(&apex(), &path, kept(&state)).unwrap();
        assert_eq!(held.update(&adding("NEW.ISI.EDU."), &first), Ok(true));
        let text = fs::read_to_string(&path).unwrap();
        fs::write(&path, text.replace(" 20 ", " 30 ")).unwrap();
        held.updating(true);
        let kept_version = held.zone(&apex(), &path, kept(&state)).unwrap();
        assert_eq!(kept_version.soa().serial, 21, "the update");
        held.updating(false);
        let read = held.zone(&apex(), &path, kept(&state)).unwrap();
        assert_eq!(read.soa().serial, 30, "the file");
    }

    #[test]
    fn the_zones_are_counted_and_a_reading_drops_those_it_did_not_use() {
        use metrics_util::debugging::{DebugValue, DebuggingRecorder};

        let dir = tempfile::tempdir().unwrap();
        let path = isi(dir.path());
        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        // Each metric: its name, whether it is described, its value.
        let read = || {
            let mut metrics: Vec<_> = (snapshotter.snapshot().into_vec().into_iter())
                .map(|(key, _, description, value)| {
                    let value = match value {
                        DebugValue::Counter(count) => format!("{count}"),
                        DebugValue::Gauge(gauge) => format!("{gauge}"),
                        DebugValue::Histogram(_) => String::new(),
                    };
                    (key.key().name().to_owned(), description.is_some(), value)
                })
                .collect();
            metrics.sort();
            metrics
        };
        let mut held = Held::default();
        metrics::with_local_recorder(&recorder, || {
            describe();
            held.begin();
            held.zone(&apex(), &path, plain(&path)).unwrap();
            held.end();
        });
        let metric = |name: &str, value: &str| (name.to_owned(), true, value.to_owned());
        assert_eq!(
            read(),
            [metric(LOADS, "1"), metric(SERIAL, "20"), metric(ZONES, "1")]
        );
        // A reading that does not name the zone drops it: its series reads 0, none is left to remove. A snapshot
        // of the recorder resets its gauges, so the zone is named again, and the next reading, the one read, drops it.
        metrics::with_local_recorder(&recorder, || {
            held.begin();
            held.zone(&apex(), &path, plain(&path)).unwrap();
            held.end();
            held.begin();
            held.end();
        });
        assert_eq!(read()[1], metric(SERIAL, "0"));
        assert_eq!(read()[2], metric(ZONES, "0"));
        assert!(held.zones.is_empty());

        // A secondary zone's version the same (D215).
        let zone = Held::default().zone(&apex(), &path, plain(&path)).unwrap();
        metrics::with_local_recorder(&recorder, || {
            held.transferred(apex(), Some(zone));
            held.begin();
            assert!(held.secondary(&apex()).is_some());
            held.end();
            held.begin();
            held.end();
        });
        assert_eq!(read()[1], metric(SERIAL, "0"));
        assert_eq!(read()[2], metric(ZONES, "0"));
        assert!(held.secondaries.is_empty());
    }

    /// D208: the gauges describe what is served, so a reload that fails as a whole, after its zones were read,
    /// leaves them as they were: the zones it did not name are still served.
    #[test]
    fn the_gauges_stay_after_a_reload_that_failed() {
        use metrics_util::debugging::{DebugValue, DebuggingRecorder};

        let dir = tempfile::tempdir().unwrap();
        let isi = isi(dir.path());
        let example = dir.path().join("example.zone");
        fs::copy(
            dedens_testkit::path("zones/rfc4035_appendix_a.zone"),
            &example,
        )
        .unwrap();
        let config = |zones: &str, tries: u8| {
            format!(
                "listen: ['127.0.0.1:53']\npipeline: [zones, up]\nstages:\n  zones:\n    type: authoritative\n    zones:\n{zones}  up:\n    type: forward\n    servers: ['192.0.2.1']\n    tries: {tries}\n"
            )
        };
        let zone = |name: &str, file: &Path| {
            format!("      - {{name: {name}, file: '{}'}}\n", file.display())
        };
        let both = zone("ISI.EDU", &isi) + &zone("example", &example);
        let one = zone("ISI.EDU", &isi);
        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        let mut store = crate::lists::Store::default();
        let read = |text: String, store: &mut crate::lists::Store| {
            metrics::with_local_recorder(&recorder, || {
                crate::config::read(
                    &text,
                    |_| None,
                    (&dedens_server::Pipeline::default(), None),
                    store,
                )
            })
        };
        read(config(&both, 1), &mut store).unwrap();
        // The zones are read, and the forward stage after them is refused: `tries` is above 5.
        read(config(&one, 9), &mut store).unwrap_err();
        assert!(store.zones.zones.values().any(|kept| kept.used));
        let gauges: Vec<_> = (snapshotter.snapshot().into_vec().into_iter())
            .filter(|(key, ..)| key.key().name() == SERIAL || key.key().name() == ZONES)
            .map(|(key, _, _, value)| match value {
                DebugValue::Gauge(gauge) => (key.key().name().to_owned(), gauge.into_inner()),
                other => panic!("{other:?}"),
            })
            .collect();
        assert_eq!(
            gauges.iter().filter(|(name, _)| name == SERIAL).count(),
            2,
            "{gauges:?}"
        );
        assert!(gauges.iter().all(|(_, value)| *value >= 2.0), "{gauges:?}");
        assert!(gauges.contains(&(ZONES.to_owned(), 2.0)), "{gauges:?}");
    }

    #[test]
    fn a_zone_is_loaded_again_only_when_a_file_it_reads_changed() {
        let dir = tempfile::tempdir().unwrap();
        let path = isi(dir.path());
        let mut held = Held::default();
        let first = held.zone(&apex(), &path, plain(&path)).unwrap();
        assert_eq!(first.soa().serial, 20);
        let again = held.zone(&apex(), &path, plain(&path)).unwrap();
        assert!(Arc::ptr_eq(&first, &again), "kept");
        // The included file changes, longer: its stamp shows it.
        let mut mailboxes = fs::read_to_string(dir.path().join("mailboxes.zone")).unwrap();
        mailboxes.push_str("ADDED MB F.ISI.ARPA.\n");
        fs::write(dir.path().join("mailboxes.zone"), mailboxes).unwrap();
        let changed = held.zone(&apex(), &path, plain(&path)).unwrap();
        assert!(!Arc::ptr_eq(&first, &changed), "loaded again");
        assert_eq!(changed.record_count(), first.record_count() + 1);
    }

    /// What `held` has for the zone of `path` and `apex()`: how many changes its IXFR history holds.
    fn changes_held(held: &Held, path: &Path) -> usize {
        held.history(&apex(), path).len()
    }

    /// Rewrites the zone file at `path` and the file it includes: serial 20 becomes `serial`, and `added` is a
    /// record more in the mailboxes.
    fn rewrite(dir: &Path, path: &Path, serial: u32, added: &str) {
        let text = fs::read_to_string(path).unwrap();
        let text = text.replace("20     ; SERIAL", &format!("{serial}     ; SERIAL"));
        fs::write(path, text).unwrap();
        let mut mailboxes = fs::read_to_string(dir.join("mailboxes.zone")).unwrap();
        mailboxes.push_str(added);
        fs::write(dir.join("mailboxes.zone"), mailboxes).unwrap();
    }

    /// A reload whose serial went up adds its changes to the history; one whose files changed and whose zone did
    /// not (a comment, a blank line) keeps it; one whose zone changed and serial did not resets it, with a warning.
    #[test]
    fn a_reload_keeps_the_history_unless_the_zone_changed_without_its_serial() {
        use std::sync::Mutex;

        #[derive(Clone, Default)]
        struct Log(Arc<Mutex<Vec<u8>>>);
        impl io::Write for Log {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.0.lock().unwrap().write(bytes)
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let log = Log::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer({
                let log = log.clone();
                move || log.clone()
            })
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            let dir = tempfile::tempdir().unwrap();
            let path = isi(dir.path());
            let mut held = Held::default();
            held.zone(&apex(), &path, plain(&path)).unwrap();
            assert_eq!(changes_held(&held, &path), 0);
            rewrite(dir.path(), &path, 21, "ADDED MB F.ISI.ARPA.\n");
            held.zone(&apex(), &path, plain(&path)).unwrap();
            assert_eq!(changes_held(&held, &path), 1);
            // Only a comment more: the zone is the same, the files are not.
            rewrite(dir.path(), &path, 21, "; nothing more\n");
            held.zone(&apex(), &path, plain(&path)).unwrap();
            assert_eq!(changes_held(&held, &path), 1, "kept");
            assert!(!String::from_utf8_lossy(&log.0.lock().unwrap()).contains("WARN"));
            // A record more, the serial the same.
            rewrite(dir.path(), &path, 21, "ADDED2 MB F.ISI.ARPA.\n");
            held.zone(&apex(), &path, plain(&path)).unwrap();
            assert_eq!(changes_held(&held, &path), 0, "reset");
        });
        let log = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
        assert!(log.contains("WARN"), "{log}");
        assert!(log.contains("its serial did not"), "{log}");
    }

    /// D227: the pods of the configuration apply to the version taken at each reading: one cluster per `pods`, kept
    /// while it does not change, and the version is taken once.
    #[test]
    fn the_pods_apply_to_the_version_served_at_each_reading() {
        let dir = tempfile::tempdir().unwrap();
        let path = isi(dir.path());
        let zone = Held::default().zone(&apex(), &path, plain(&path)).unwrap();
        let (wakes, _woken) = std::sync::mpsc::channel();
        let slot = Arc::new(Slot::new(wakes));
        let mut held = Held::default();
        held.generating(Some(Arc::clone(&slot)));
        assert!(!held.built(), "nothing left");
        assert!(held.generated(&apex(), Pods::Insecure).is_none());
        assert!(slot.leave(Built {
            zones: vec![(zone, History::default())],
            namespaces: std::collections::BTreeSet::from(["default".parse().unwrap()]),
            synced: true,
            since: Instant::now(),
        }));
        assert!(held.built());
        assert!(!held.built(), "taken once");
        let cluster = |held: &mut Held, pods| held.generated(&apex(), pods).unwrap().2.unwrap();
        let insecure = cluster(&mut held, Pods::Insecure);
        assert!(Arc::ptr_eq(&insecure, &cluster(&mut held, Pods::Insecure)));
        let disabled = cluster(&mut held, Pods::Disabled);
        assert!(!Arc::ptr_eq(&insecure, &disabled), "made anew");
        assert!(Arc::ptr_eq(&disabled, &cluster(&mut held, Pods::Disabled)));
        held.generating(None);
        assert!(!held.built(), "no source");
    }

    #[test]
    fn a_zone_failing_keeps_its_last_version_once_serving() {
        let dir = tempfile::tempdir().unwrap();
        let path = isi(dir.path());
        let mut held = Held::default();
        let first = held.zone(&apex(), &path, plain(&path)).unwrap();
        fs::write(&path, "this is not a zone\n").unwrap();
        let error = held.zone(&apex(), &path, plain(&path)).unwrap_err();
        assert!(
            format!("{error:#}").contains("loading zone `ISI.EDU.`"),
            "{error:#}"
        );
        held.serve();
        held.begin();
        let kept = held.zone(&apex(), &path, plain(&path)).unwrap();
        assert!(Arc::ptr_eq(&first, &kept));
        held.end();
        assert_eq!(held.zones.len(), 1);
        // A zone new to the configuration has no version to keep.
        let other: Name<'static> = "other.example.".parse().unwrap();
        assert!(held.zone(&other, &path, plain(&path)).is_err());
    }

    #[test]
    fn an_include_outside_the_directory_of_the_zone_file_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let zones = dir.path().join("zones");
        fs::create_dir(&zones).unwrap();
        let path = isi(&zones);
        fs::rename(
            zones.join("mailboxes.zone"),
            dir.path().join("mailboxes.zone"),
        )
        .unwrap();
        let text = fs::read_to_string(&path).unwrap();
        for name in [
            "../mailboxes.zone",
            &dir.path().join("mailboxes.zone").display().to_string(),
        ] {
            fs::write(&path, text.replace("mailboxes.zone", name)).unwrap();
            let error = Held::default()
                .zone(&apex(), &path, plain(&path))
                .unwrap_err();
            assert!(
                format!("{error:#}").contains("the directory of the zone file"),
                "{error:#}"
            );
        }
        // A link inside that leads outside is the same.
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(dir.path().join("mailboxes.zone"), zones.join("link.zone"))
                .unwrap();
            fs::write(&path, text.replace("mailboxes.zone", "link.zone")).unwrap();
            let error = Held::default()
                .zone(&apex(), &path, plain(&path))
                .unwrap_err();
            assert!(
                format!("{error:#}").contains("the directory of the zone file"),
                "{error:#}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_link_retargeted_loads_the_zone_again() {
        let dir = tempfile::tempdir().unwrap();
        let path = isi(dir.path());
        let (link, one, two) = ("link.zone", "one.zone", "two.zone");
        let mailboxes = fs::read_to_string(dir.path().join("mailboxes.zone")).unwrap();
        fs::write(dir.path().join(one), &mailboxes).unwrap();
        fs::write(
            dir.path().join(two),
            format!("{mailboxes}ADDED MB F.ISI.ARPA.\n"),
        )
        .unwrap();
        std::os::unix::fs::symlink(one, dir.path().join(link)).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        fs::write(&path, text.replace("mailboxes.zone", link)).unwrap();
        let mut held = Held::default();
        let first = held.zone(&apex(), &path, plain(&path)).unwrap();
        // The files the link and its target are both stamped.
        assert!(held.zones.values().next().unwrap().files.len() >= 3);
        fs::remove_file(dir.path().join(link)).unwrap();
        std::os::unix::fs::symlink(two, dir.path().join(link)).unwrap();
        let again = held.zone(&apex(), &path, plain(&path)).unwrap();
        assert_eq!(again.record_count(), first.record_count() + 1);
    }

    #[test]
    fn a_file_over_the_most_bytes_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = isi(dir.path());
        let len = fs::metadata(&path).unwrap().len();
        assert!(load(&apex(), &path, len, &mut Files::new()).is_ok());
        let mut files = Files::new();
        let error = load(&apex(), &path, len - 1, &mut files).unwrap_err();
        assert!(
            format!("{error:#}").contains(&format!("is over {} bytes", len - 1)),
            "{error:#}"
        );
        // A file that was not read has no stamp, so the zone is tried again at the next load, however it failed.
        assert_eq!(files.len(), 1);
        assert!(files[0].1.is_none());
    }

    #[cfg(unix)]
    #[test]
    fn a_file_that_is_not_a_regular_one_is_refused_without_waiting() {
        let dir = tempfile::tempdir().unwrap();
        let path = isi(dir.path());
        fs::remove_file(&path).unwrap();
        nix::unistd::mkfifo(&path, nix::sys::stat::Mode::S_IRWXU).unwrap();
        let error = load(&apex(), &path, MAX_ZONE_FILE_BYTES, &mut Files::new()).unwrap_err();
        assert!(
            format!("{error:#}").contains("not a regular file"),
            "{error:#}"
        );
        // A directory is no file either.
        let error = load(&apex(), dir.path(), MAX_ZONE_FILE_BYTES, &mut Files::new()).unwrap_err();
        assert!(
            format!("{error:#}").contains("not a regular file"),
            "{error:#}"
        );
    }

    #[test]
    fn a_zone_that_failed_is_not_loaded_again_until_its_files_change() {
        let dir = tempfile::tempdir().unwrap();
        let path = isi(dir.path());
        let recorder = metrics_util::debugging::DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        // The loads that failed, counted.
        let errors = || {
            (snapshotter.snapshot().into_vec().into_iter())
                .filter(|(key, ..)| key.key().name() == LOADS)
                .filter(|(key, ..)| key.key().labels().any(|label| label.value() == "error"))
                .count()
        };
        let mut held = Held::default();
        let first = held.zone(&apex(), &path, plain(&path)).unwrap();
        held.serve();
        // The included file goes: a failure, recorded with the state of the file that is not there.
        let mailboxes = dir.path().join("mailboxes.zone");
        let text = fs::read_to_string(&mailboxes).unwrap();
        fs::remove_file(&mailboxes).unwrap();
        metrics::with_local_recorder(&recorder, || {
            for _ in 0..3 {
                assert!(Arc::ptr_eq(
                    &first,
                    &held.zone(&apex(), &path, plain(&path)).unwrap()
                ));
            }
        });
        assert_eq!(errors(), 1, "tried once, the others skipped");
        // The file is back: its state is not the one that failed, the zone loads.
        fs::write(&mailboxes, text).unwrap();
        let again = held.zone(&apex(), &path, plain(&path)).unwrap();
        assert!(!Arc::ptr_eq(&first, &again), "loaded again");
        assert!(held.zones.values().next().unwrap().failed.is_none());
    }
}
