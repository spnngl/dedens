//! The updates of the zones whose access lists permit them (RFC 2136, D216). A serving thread hands each to the
//! thread reloading ([`Updates::ask`]), which makes them one at a time (§3.7) on the zones it holds
//! ([`Held::update`](crate::zones::Held::update)), saves each new version before the reply (§3.5, [`save`]),
//! serves it, then answers.
//!
//! A zone updated is kept in its directory of `state_dir/zones` ([`secondary::zone_dir`](crate::secondary::zone_dir),
//! shared with the secondaries'): `zone`, the version served, written whole after each update by the secondaries'
//! writer, and `journal`, its changesets (D207), the history a transfer by IXFR reads, which a load reads again
//! ([`restore`]). The `zone` is the commit point ([`save`]). At a load, the version saved serves, whatever the zone's `update` list is, unless the zone
//! file's serial is ahead of it ([`restore`]): an operator's edit with a higher serial replaces the updates, as
//! BIND's and Knot's `zonefile-load: difference` do not.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock, PoisonError, mpsc};

use anyhow::{Context as _, ensure};
use dedens_proto::edns::InfoCode;
use dedens_proto::{Name, Rcode, Serial, Update};
use dedens_server::History;
use dedens_zone::journal::{Journal, JournalError, JournalLimits};
use dedens_zone::{Updated, Zone};

use crate::rollover::Wake;
use crate::secondary::disk::{self, JOURNAL, TIMERS, ZONE};

/// The most updates waiting for the thread reloading, all zones together: 100, BIND's `update-quota`
/// (`bin/include/defaultconfig.h`), past which it drops them. One past it is REFUSED with EDE 14, Not Ready (RFC
/// 8914 §4.15), Knot's reply.
pub(crate) const MAX_PENDING: usize = 100;

/// The most updates of one zone waiting: 8, the figure Knot refuses past while a zone's updates are frozen
/// (`update_process_query`, `src/knot/nameserver/update.c`), so that the clients of one zone cannot fill
/// [`MAX_PENDING`] and starve the others.
pub(crate) const MAX_PENDING_PER_ZONE: usize = 8;

/// The updates waiting, all and by zone.
#[derive(Debug, Default)]
struct Pending {
    total: usize,
    zones: HashMap<Name<'static>, usize>,
}

/// Where the serving threads hand updates: the thread reloading, once started, and the count waiting for it.
#[derive(Debug, Default)]
pub(crate) struct Updates {
    pending: Arc<Mutex<Pending>>,
    reload: OnceLock<mpsc::Sender<Wake>>,
}

impl Updates {
    /// Connects it to the thread reloading.
    pub(crate) fn connect(&self, reload: mpsc::Sender<Wake>) {
        let _ = self.reload.set(reload);
    }

    /// Hands `update`, of the zone `zone` as the pipeline that admitted it serves it, to the thread reloading: what
    /// it made of it comes on the channel returned, the RCODE of the reply; nothing when the thread panicked. Else
    /// the RCODE and EDE of the reply: SERVFAIL with no thread reloading (§3.4.2.1), REFUSED with EDE 14 past
    /// [`MAX_PENDING`] or, for the zone, [`MAX_PENDING_PER_ZONE`].
    pub(crate) fn ask(
        &self,
        zone: Arc<Zone>,
        update: Update<'static>,
    ) -> Result<flume::Receiver<Rcode>, (Rcode, Option<InfoCode>)> {
        let reload = self.reload.get().ok_or((Rcode::SERVFAIL, None))?;
        let apex = update.zone().clone();
        {
            let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
            let waiting = pending.zones.get(&apex).copied().unwrap_or(0);
            if pending.total >= MAX_PENDING || waiting >= MAX_PENDING_PER_ZONE {
                return Err((Rcode::REFUSED, Some(InfoCode::NOT_READY)));
            }
            pending.total += 1;
            pending.zones.insert(apex.clone(), waiting + 1);
        }
        let (made, answer) = flume::bounded(1);
        let asked = Asked {
            update,
            zone,
            made,
            pending: Arc::clone(&self.pending),
            apex,
        };
        reload
            .send(Wake::Update(Box::new(asked)))
            .map_err(|_| (Rcode::SERVFAIL, None))?;
        Ok(answer)
    }
}

/// An UPDATE handed to the thread reloading, counted waiting until dropped.
#[derive(Debug)]
pub(crate) struct Asked {
    pub(crate) update: Update<'static>,
    /// The zone the pipeline that admitted it serves ([`Held::update`](crate::zones::Held::update)).
    pub(crate) zone: Arc<Zone>,
    made: flume::Sender<Rcode>,
    pending: Arc<Mutex<Pending>>,
    apex: Name<'static>,
}

impl Asked {
    /// Hands `rcode`, what was made of it, to the serving thread, which may have given up.
    pub(crate) fn answer(&self, rcode: Rcode) {
        let _ = self.made.send(rcode);
    }
}

impl Drop for Asked {
    fn drop(&mut self) {
        let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        pending.total = pending.total.saturating_sub(1);
        if let Some(waiting) = pending.zones.get_mut(&self.apex) {
            *waiting = waiting.saturating_sub(1);
            if *waiting == 0 {
                pending.zones.remove(&self.apex);
            }
        }
    }
}

/// What [`restore`] made of a zone's directory: the zone to serve, and what goes with it.
#[derive(Debug)]
pub(crate) struct Restored {
    pub(crate) zone: Zone,
    /// The journal of the saved version, opened, when it serves: later appends go to it.
    pub(crate) journal: Option<Journal>,
    /// The changes the journal holds, which lead to `zone`: what an IXFR is answered from after a restart (RFC 1995
    /// §4, D207, D216). Empty when the zone file serves.
    pub(crate) history: History,
    /// Whether the zone file replaced what was saved: the history and the journal of before are not those of `zone`
    /// any more, and a holder of them drops them, and removes what is saved ([`discard`]) when it is sure of it.
    pub(crate) replaced: bool,
}

impl Restored {
    /// `zone`, from the file, with nothing of the directory, and nothing replaced.
    pub(crate) fn file(zone: Zone) -> Self {
        Self {
            zone,
            journal: None,
            history: History::default(),
            replaced: false,
        }
    }
}

/// The zone the file loaded, `file`, from the files `read`, or the version of it saved in `dir` when there is one and
/// the file's serial is not ahead of it (RFC 1982). It does not matter whether the zone takes updates now: what an
/// update made stays served, as a zone file reverted would take the serial back below what secondaries hold.
///
/// A directory that holds `timers` is a secondary's, from before the zone became a primary's (D215): its copy is
/// not the zone file's version, so the file serves and the directory is left as it is. The `.part` files that a
/// killed process left in the directory are removed first (D104).
///
/// The history the journal holds comes with the saved version, so that a transfer by IXFR from a version before the
/// restart is answered with the changes (D216); a journal that does not end at the version is not one.
///
/// A zone file that wins is [`Restored::replaced`]: what was saved, the version and the changesets that end at it,
/// is not what is served any more, and the holder removes it ([`discard`]) once the reading that loaded the file
/// ended: a reading that fails leaves the versions of before served, with what they were saved in. A zone file that
/// does not win, though edited since the last update, is warned of:
/// its edit is ignored until the serial is raised.
pub(crate) fn restore<'a>(
    file: Zone,
    read: impl IntoIterator<Item = &'a Path>,
    dir: &Path,
) -> Restored {
    let apex = file.apex().clone();
    if dir.join(TIMERS).exists() {
        tracing::warn!(zone = %apex, dir = %dir.display(), "directory holds a secondary's files: the zone file serves, they are left");
        return Restored::file(file);
    }
    let (path, journal) = (dir.join(ZONE), dir.join(JOURNAL));
    crate::download::sweep(&[path.clone(), journal.clone()], dir);
    if !path.exists() {
        return Restored::file(file);
    }
    let saved = match crate::zones::stored(&apex, &path) {
        Ok(saved) => saved,
        Err(error) => {
            tracing::error!(zone = %apex, file = %path.display(), error = format!("{error:#}"), "updated zone not read, serving the zone file");
            return Restored::file(file);
        }
    };
    let (ours, theirs) = (saved.soa().serial, file.soa().serial);
    if Serial::new(theirs) > Serial::new(ours) {
        tracing::warn!(zone = %apex, serial = theirs, updated = ours, "zone file ahead of the updates: they are dropped");
        return Restored {
            replaced: true,
            ..Restored::file(file)
        };
    }
    if edited_since(read, &path) {
        tracing::warn!(zone = %apex, serial = theirs, updated = ours, "zone file edited since the last update, its serial not ahead of it: the edit is ignored until the serial is raised");
    }
    tracing::info!(zone = %apex, serial = ours, "zone updated before: its last version serves");
    let (journal, history) = replayed(&apex, &journal, &saved);
    Restored {
        zone: saved,
        journal,
        history,
        replaced: false,
    }
}

/// The journal at `path` opened, and the history it makes, when it ends at the version `saved`: a journal that does
/// not (a crash between the zone and the changeset, or a journal dropped after an error) cannot serve IXFR, and is
/// cleared by the next append ([`append`]). One that cannot be opened is warned of, and left to [`save`].
fn replayed(apex: &Name<'_>, path: &Path, saved: &Zone) -> (Option<Journal>, History) {
    if !path.exists() {
        return (None, History::default());
    }
    let journal = match Journal::open(path, JournalLimits::default()) {
        Ok(journal) => journal,
        Err(error) => {
            tracing::warn!(zone = %apex, file = %path.display(), %error, "journal not read, IXFR falls back to AXFR");
            return (None, History::default());
        }
    };
    if journal.tip() != Some(Serial::new(saved.soa().serial)) {
        return (Some(journal), History::default());
    }
    let records = saved.record_count();
    let history = (journal.changesets().cloned()).fold(History::default(), |history, changeset| {
        history.with(changeset, records)
    });
    (Some(journal), history)
}

/// Removes the zone saved in `dir` and its journal, which the zone file replaces ([`Restored::replaced`]).
pub(crate) fn discard(apex: &Name<'_>, dir: &Path) {
    for name in [ZONE, JOURNAL] {
        let path = dir.join(name);
        match std::fs::remove_file(&path) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                tracing::warn!(zone = %apex, file = %path.display(), %error, "saved file not removed");
            }
            _ => {}
        }
    }
}

/// Whether one of the files `read` was modified after the file `saved` was.
fn edited_since<'a>(read: impl IntoIterator<Item = &'a Path>, saved: &Path) -> bool {
    let modified = |path: &Path| {
        std::fs::metadata(path)
            .and_then(|meta| meta.modified())
            .ok()
    };
    let Some(saved) = modified(saved) else {
        return false;
    };
    read.into_iter()
        .filter_map(modified)
        .any(|modified| modified > saved)
}

/// Saves `updated` in `dir`, made if missing: the zone whole, which is the commit point, then its changeset appended
/// to `journal`, opened at the first. The zone written is the version a restart serves, so the update is made once
/// it is: a journal that fails after it is dropped and its file removed, logged, and the transfers by IXFR of the
/// versions before fall back to AXFR (RFC 1995 §4), rather than the client being told the update failed (RFC 2136
/// §3.4.2.1) of one a restart would serve. A journal whose last serial is not where the changeset starts, after a
/// crash between the two, is cleared first: what it held cannot serve IXFR.
///
/// # Errors
///
/// The directory or the zone not written: the update is not made. So is one into a directory that holds `timers`,
/// a secondary's, from before the zone became a primary's: its copy is not overwritten ([`restore`]).
pub(crate) fn save(
    dir: &Path,
    updated: &Updated,
    journal: &mut Option<Journal>,
) -> anyhow::Result<()> {
    ensure!(
        !dir.join(TIMERS).exists(),
        "`{}` holds a secondary's files: not overwritten",
        dir.display()
    );
    disk::made(dir)?;
    let path = dir.join(ZONE);
    crate::download::replace_with(&path, |out| disk::write_zone(&updated.loaded.zone, out))
        .with_context(|| format!("writing `{}`", path.display()))?;
    let path = dir.join(JOURNAL);
    if let Err(error) = append(&path, updated, journal) {
        let apex = updated.loaded.zone.apex();
        tracing::error!(zone = %apex, file = %path.display(), %error, "journal not written, dropped: IXFR falls back to AXFR");
        *journal = None;
        if let Err(error) = std::fs::remove_file(&path)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(zone = %apex, file = %path.display(), %error, "journal not removed");
        }
    }
    Ok(())
}

/// Appends the changeset of `updated` to the journal at `path`, opened in `journal` if it is not.
fn append(
    path: &Path,
    updated: &Updated,
    journal: &mut Option<Journal>,
) -> Result<(), JournalError> {
    let journal = match journal {
        Some(journal) => journal,
        None => journal.insert(Journal::open(path, JournalLimits::default())?),
    };
    match journal.append(&updated.changeset) {
        Err(JournalError::NotConsecutive { .. }) => {
            journal.clear()?;
            journal.append(&updated.changeset)
        }
        appended => appended,
    }
    .map(|_| ())
}

#[cfg(test)]
pub(crate) mod tests {
    use dedens_proto::rdata::RData;
    use dedens_proto::{Class, Message, Opcode, Question, Record, RecordType, Ttl};
    use dedens_testkit::dns;
    use dedens_zone::{Limits, Source};

    use super::*;

    /// The zone of RFC 1035 §5.3, from `testdata/zones/`.
    pub(crate) fn isi() -> Zone {
        let zones = dedens_testkit::path("zones");
        let text = std::fs::read_to_string(zones.join("rfc1035_isi.zone")).unwrap();
        let text = text.replace("<SUBSYS>ISI-MAILBOXES.TXT", "mailboxes.zone");
        let mailboxes = std::fs::read(zones.join("rfc1035_isi_mailboxes.zone")).unwrap();
        let source = Source {
            name: "isi.zone",
            text: text.as_bytes(),
            default_ttl: Some(Ttl::from_wire(3600)),
        };
        let mut include = |_: &str| Ok(mailboxes.clone());
        let loaded = Zone::load(dns("ISI.EDU."), source, &mut include, &Limits::default());
        loaded.unwrap().zone
    }

    /// An UPDATE of `ISI.EDU.` adding an A record at `owner`.
    pub(crate) fn adding(owner: &str) -> Update<'static> {
        let mut message = Message::query(1, Question::new(dns("ISI.EDU."), RecordType::SOA));
        message.header.opcode = Opcode::UPDATE;
        let data = RData::A([10, 0, 0, 1].into());
        let record = Record::new(dns(owner), Class::IN, Ttl::from_wire(3600), &data);
        message.authority.push(record);
        Update::read(message).unwrap()
    }

    /// What `adding` each of `owners` makes of `zone`, one after the other.
    fn made(zone: &Zone, owners: &[&str]) -> Vec<Updated> {
        let mut made: Vec<Updated> = Vec::new();
        for owner in owners {
            let from = made.last().map_or(zone, |last| &last.loaded.zone);
            let updated = from.update(&adding(owner), &Limits::default());
            made.push(updated.unwrap().unwrap());
        }
        made
    }

    /// D216: a journal that does not end where the changeset starts, as a crash between the two writes leaves it, is
    /// cleared and holds the changeset alone, on disk as in memory.
    #[test]
    fn a_journal_with_a_hole_is_cleared() {
        let dir = tempfile::tempdir().unwrap();
        let updated = made(&isi(), &["A.ISI.EDU.", "B.ISI.EDU.", "C.ISI.EDU."]);
        let mut journal = None;
        save(dir.path(), &updated[0], &mut journal).unwrap();
        // The second never reached the journal.
        save(dir.path(), &updated[2], &mut journal).unwrap();
        let journal = journal.unwrap();
        assert_eq!((journal.len(), journal.tip()), (1, Some(Serial::new(23))));
        let read = Journal::open(dir.path().join("journal"), JournalLimits::default()).unwrap();
        assert_eq!((read.len(), read.tip()), (1, Some(Serial::new(23))));
    }

    /// A zone file edited after the zone saved is told by its modification time, and each file read counts.
    #[test]
    fn a_file_edited_after_the_saved_zone_is_told() {
        let dir = tempfile::tempdir().unwrap();
        let (saved, file, included) = ("saved", "file", "included");
        let at = |name: &str, seconds: u64| {
            let path = dir.path().join(name);
            let time = std::time::UNIX_EPOCH + std::time::Duration::from_secs(seconds);
            std::fs::File::create(&path)
                .unwrap()
                .set_modified(time)
                .unwrap();
            path
        };
        let (saved, file, included) = (at(saved, 100), at(file, 100), at(included, 99));
        assert!(
            !edited_since([file.as_path(), included.as_path()], &saved),
            "level"
        );
        let later = at("file", 101);
        assert!(
            edited_since([included.as_path(), later.as_path()], &saved),
            "later"
        );
        assert!(
            !edited_since([later.as_path()], &dir.path().join("none")),
            "nothing saved"
        );
    }

    /// D216: a directory of the secondary the zone was, its `timers` there, is neither read nor written: the zone
    /// file serves, and an update is not saved over its copy.
    #[test]
    fn a_secondarys_directory_is_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let updated = made(&isi(), &["A.ISI.EDU."]);
        save(dir.path(), &updated[0], &mut None).unwrap();
        std::fs::write(dir.path().join(TIMERS), "refreshed 1\nexpires 2\n").unwrap();
        let zone = std::fs::read(dir.path().join(ZONE)).unwrap();
        let restored = restore(isi(), [], dir.path());
        assert!(restored.zone == isi(), "the zone file serves");
        assert!(restored.journal.is_none() && restored.history.is_empty() && !restored.replaced);
        let error = save(dir.path(), &updated[0], &mut None).unwrap_err();
        assert!(
            format!("{error:#}").contains("secondary's files"),
            "{error:#}"
        );
        assert_eq!(std::fs::read(dir.path().join(ZONE)).unwrap(), zone);
        assert!(dir.path().join(JOURNAL).exists());
    }

    /// D216: the history a journal holds is that of the version saved, the changes that lead to it, so that an IXFR
    /// from before a restart is answered with them; a journal that does not end at the version holds none.
    #[test]
    fn the_history_is_that_of_the_journal() {
        let dir = tempfile::tempdir().unwrap();
        let updated = made(&isi(), &["A.ISI.EDU.", "B.ISI.EDU."]);
        let mut journal = None;
        for each in &updated {
            save(dir.path(), each, &mut journal).unwrap();
        }
        let restored = restore(isi(), [], dir.path());
        assert!(restored.zone == updated[1].loaded.zone, "the last version");
        assert_eq!(restored.history.len(), 2);
        assert_eq!(restored.history.tip(), Some(Serial::new(22)));
        assert_eq!(restored.journal.map(|journal| journal.len()), Some(2));
        // A zone saved after a journal that never got the changeset: not the version the journal ends at.
        crate::download::replace_with(&dir.path().join(ZONE), |out| {
            disk::write_zone(&updated[0].loaded.zone, out)
        })
        .unwrap();
        let restored = restore(isi(), [], dir.path());
        assert_eq!(restored.zone, updated[0].loaded.zone);
        assert!(restored.history.is_empty(), "none that ends at it");
        assert!(
            restored.journal.is_some(),
            "left for the next update to clear"
        );
    }

    /// D104: the `.part` files a killed update left beside the zone and the journal are removed by a load, and the
    /// files of others are not.
    #[test]
    fn the_leftovers_of_a_killed_update_are_removed() {
        let dir = tempfile::tempdir().unwrap();
        let updated = made(&isi(), &["A.ISI.EDU."]);
        save(dir.path(), &updated[0], &mut None).unwrap();
        let torn = ["zone.k3Ux9f.part", "journal.Q1w2e3.part"];
        let others = ["zones.k3Ux9f.part", "other.part", "notes"];
        for name in torn.iter().chain(&others) {
            std::fs::write(dir.path().join(name), "half").unwrap();
        }
        let _ = restore(isi(), [], dir.path());
        assert!(torn.iter().all(|name| !dir.path().join(name).exists()));
        assert!(others.iter().all(|name| dir.path().join(name).exists()));
    }

    /// An UPDATE of the zone `apex` with no change.
    fn update(apex: &str) -> Update<'static> {
        let mut message = Message::query(1, Question::new(dns(apex), RecordType::SOA));
        message.header.opcode = Opcode::UPDATE;
        Update::read(message).unwrap()
    }

    /// D216: the count of a zone with no update waiting is dropped, so that the zones asked of do not pile up.
    #[test]
    fn a_zone_with_no_update_waiting_is_forgotten() {
        let updates = Updates::default();
        let (reload, wakes) = mpsc::channel();
        updates.connect(reload);
        let _made = updates.ask(Arc::new(isi()), update("a.example.")).unwrap();
        assert_eq!(updates.pending.lock().unwrap().zones.len(), 1);
        let Ok(Wake::Update(asked)) = wakes.try_recv() else {
            unreachable!("an update");
        };
        drop(asked);
        assert!(updates.pending.lock().unwrap().zones.is_empty());
    }

    /// Eight updates of a zone wait, a ninth is refused though the others have room; a hundred of all the zones
    /// wait, whatever the zone of the next; one answered makes room for its zone alone; one the thread drops
    /// unanswered is not answered.
    #[test]
    fn the_updates_waiting_are_bounded_by_zone_and_together() {
        let updates = Updates::default();
        let zone = Arc::new(isi());
        assert_eq!(
            updates.ask(Arc::clone(&zone), update("example.")).err(),
            Some((Rcode::SERVFAIL, None)),
            "no thread reloading"
        );
        let (reload, wakes) = mpsc::channel();
        updates.connect(reload);
        let refused = Some((Rcode::REFUSED, Some(InfoCode::NOT_READY)));
        let ask = |apex: &str| updates.ask(Arc::clone(&zone), update(apex));
        let first: Vec<_> = (0..8).map(|_| ask("a.example.").unwrap()).collect();
        assert_eq!(ask("a.example.").err(), refused, "a ninth of a zone");
        assert_eq!(ask("A.EXAMPLE.").err(), refused, "whatever the case");
        let _others: Vec<_> = (0..92)
            .map(|at| ask(&format!("z{}.example.", at / 8)).unwrap())
            .collect();
        assert_eq!(ask("other.example.").err(), refused, "a hundred and first");
        let Ok(Wake::Update(asked)) = wakes.try_recv() else {
            unreachable!("an update");
        };
        asked.answer(Rcode::NOERROR);
        drop(asked);
        assert_eq!(first[0].try_recv(), Ok(Rcode::NOERROR));
        assert!(ask("a.example.").is_ok());
        assert_eq!(ask("a.example.").err(), refused);
        drop(wakes);
        assert!(first[1].try_recv().is_err());
    }
}
