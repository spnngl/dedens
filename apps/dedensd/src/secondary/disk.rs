//! What a secondary keeps of a zone across restarts, in its directory `state_dir/zones/<zone>/` (D215): the zone
//! as text (`zone`, RFC 1035 §5), written whole at each full transfer; the changesets since (`journal`, D207),
//! appended at each incremental one; and its timers (`timers`). The text is written again when the journal no
//! longer starts at its version, a changeset too big or the oldest dropped. Knot keeps the same three, its journal
//! and timers in LMDB (`zone-in-journal`, `src/knot/journal/`, `src/knot/zone/timers.c`); NSD its zone in
//! `zonefile` and its timers in `xfrd.state` (`xfrd.c`, `xfrd_write_state`).
//!
//! Blocking file I/O, on the secondaries' thread (D215).

use std::fmt::Write as _;
use std::fs;
use std::io::{self, BufWriter, Write as _};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, bail};
use dedens_proto::{Name, Record, RecordType, Serial};
use dedens_zone::journal::{Journal, JournalError, JournalLimits};
use dedens_zone::{Changeset, Limits, Report, Zone};

use crate::download;

/// The file of the zone's text.
pub(crate) const ZONE: &str = "zone";
/// The file of its journal.
pub(crate) const JOURNAL: &str = "journal";
/// The file of its timers, which only a secondary's directory holds: a primary's (D216) is told from it by that.
pub(crate) const TIMERS: &str = "timers";

/// The longest file name, in bytes, that the file systems of the servers we run on take (ext4, XFS, APFS, ZFS).
const NAME_MAX: usize = 255;
/// The bytes of a long name kept before its digest, below [`NAME_MAX`] with the digest and the `~`.
const KEPT: usize = 200;
/// The bytes of the digest written after a long name.
const DIGEST: usize = 16;

/// The directory of the zone of `apex` below `zones`: its labels lowercased, each byte outside `[a-z0-9_-]` written
/// `%xx`, joined by dots and ended by one; the root's is `root`, which no other zone's can be. One file name per
/// zone, whatever bytes its labels hold, and none that climbs out of `zones` or hides as a dot file. A name of over
/// [`NAME_MAX`] bytes (an apex of 253 octets of `%xx` is three times that) is cut to [`KEPT`], then `~` and the
/// first [`DIGEST`] bytes of the SHA-256 of the whole in hex: `~` is written by no label, so no other zone's name
/// is that one.
pub(crate) fn dir_of(zones: &Path, apex: &Name<'_>) -> PathBuf {
    if apex.is_root() {
        return zones.join("root");
    }
    let mut name = String::new();
    for label in apex.labels() {
        for byte in label.iter().map(u8::to_ascii_lowercase) {
            if byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-' || byte == b'_' {
                name.push(char::from(byte));
            } else {
                let _ = write!(name, "%{byte:02x}");
            }
        }
        name.push('.');
    }
    if name.len() > NAME_MAX {
        let digest = ring::digest::digest(&ring::digest::SHA256, name.as_bytes());
        // Only ASCII is in `name`, so the cut is on a character boundary.
        name.truncate(KEPT);
        name.push('~');
        for byte in digest.as_ref().iter().take(DIGEST) {
            let _ = write!(name, "{byte:02x}");
        }
    }
    zones.join(name)
}

/// The timers a zone keeps across restarts (Unix seconds): when it was last refreshed, and when it expires.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Kept {
    pub(super) refreshed: u64,
    pub(super) expires: u64,
}

impl Kept {
    /// The text of the `timers` file.
    fn text(self) -> String {
        format!("refreshed {}\nexpires {}\n", self.refreshed, self.expires)
    }

    /// The timers of `text`, `None` when it is not what [`Kept::text`] writes.
    fn parse(text: &str) -> Option<Self> {
        let mut lines = text.lines();
        let mut field = |key: &str| {
            let value = lines.next()?.strip_prefix(key)?.strip_prefix(' ')?;
            value.parse().ok()
        };
        let kept = Self {
            refreshed: field("refreshed")?,
            expires: field("expires")?,
        };
        lines.next().is_none().then_some(kept)
    }
}

/// The files of one zone.
#[derive(Debug)]
pub(super) struct Disk {
    dir: PathBuf,
    /// Opened at the first changeset, or at [`Disk::load`].
    journal: Option<Journal>,
    /// The serial of the version the text holds; `None` before one is written or read.
    text: Option<Serial>,
}

impl Disk {
    pub(super) const fn new(dir: PathBuf) -> Self {
        Self {
            dir,
            journal: None,
            text: None,
        }
    }

    /// The version of `apex` kept, and its timers: the text with the journal's changesets applied. `None` when
    /// there is no text. A journal that does not apply is emptied, and the text's version served.
    ///
    /// # Errors
    ///
    /// A text that does not load, or timers that do not read: the zone is then transferred again.
    pub(super) fn load(&mut self, apex: &Name<'static>) -> anyhow::Result<Option<(Zone, Kept)>> {
        let path = self.dir.join(ZONE);
        // Before the text is looked for: a first transfer killed mid-write leaves a `.part` of up to 1 GiB and no text.
        download::sweep(&[path.clone(), self.dir.join(TIMERS)], &self.dir);
        if !path.try_exists()? {
            return Ok(None);
        }
        let timers = self.dir.join(TIMERS);
        let text = fs::read_to_string(&timers)
            .with_context(|| format!("reading `{}`", timers.display()))?;
        let Some(kept) = Kept::parse(&text) else {
            bail!("`{}` is not a timers file", timers.display());
        };
        let mut zone = crate::zones::stored(apex, &path)?;
        self.text = Some(Serial::new(zone.soa().serial));
        let journal = match self.journal() {
            Ok(journal) => journal,
            Err(error) => {
                // Derived data: the text and the timers are kept; each IXFR then writes the text whole.
                tracing::warn!(zone = %apex, error = format!("{error:#}"), "journal not opened, loading without it");
                return Ok(Some((zone, kept)));
            }
        };
        let empty = journal.is_empty();
        let applied = (journal.changes_since(Serial::new(zone.soa().serial))).map(|changes| {
            let mut newer = None::<Zone>;
            for changeset in changes {
                let from = newer.as_ref().unwrap_or(&zone);
                newer = Some(from.apply(changeset, &Limits::default())?.zone);
            }
            Ok::<_, Report>(newer)
        });
        match applied {
            Some(Ok(newer)) => zone = newer.unwrap_or(zone),
            Some(Err(report)) => {
                tracing::warn!(zone = %apex, %report, "journal does not apply, emptied");
                self.clear_journal();
            }
            None if empty => {}
            None => {
                tracing::warn!(zone = %apex, "journal does not start at the zone file, emptied");
                self.clear_journal();
            }
        }
        Ok(Some((zone, kept)))
    }

    /// Keeps `zone`, transferred whole, refreshed as `kept` says: its text, an empty journal, the timers.
    ///
    /// # Errors
    ///
    /// A directory or a file that cannot be written, but the journal: it is derived data, left as it is when it
    /// cannot be emptied (see [`Disk::clear_journal`]).
    pub(super) fn full(&mut self, zone: &Zone, kept: Kept) -> anyhow::Result<()> {
        self.write_text(zone)?;
        self.clear_journal();
        self.timers(kept)
    }

    /// Keeps `changesets`, which took the version kept to `zone`, refreshed as `kept` says: appended to the
    /// journal, the text written again when the journal no longer starts at it.
    ///
    /// # Errors
    ///
    /// A directory or a file that cannot be written.
    pub(super) fn incremental(
        &mut self,
        changesets: &[Changeset],
        zone: &Zone,
        kept: Kept,
    ) -> anyhow::Result<()> {
        let text = self.text;
        // Whether the text must be written again: the journal no longer starts at it.
        let rewrite = self.journal().and_then(|journal| {
            for changeset in changesets {
                journal.append(changeset)?;
            }
            Ok(text.is_none_or(|text| journal.changes_since(text).is_none()))
        });
        let appended = match rewrite {
            Ok(true) => self.write_text(zone),
            Ok(false) => Ok(()),
            Err(error) => Err(error),
        };
        if let Err(error) = appended {
            // The journal cannot be opened or is in an unknown state: the text, then an empty journal, keep the
            // version.
            tracing::warn!(dir = %self.dir.display(), error = format!("{error:#}"), "journal not written, writing the zone file");
            self.journal = None;
            self.write_text(zone)?;
            self.clear_journal();
        }
        self.timers(kept)
    }

    /// Writes the timers `kept`.
    ///
    /// # Errors
    ///
    /// A directory or a file that cannot be written.
    pub(super) fn timers(&self, kept: Kept) -> anyhow::Result<()> {
        made(&self.dir)?;
        let path = self.dir.join(TIMERS);
        download::replace(&path, kept.text())
            .with_context(|| format!("writing `{}`", path.display()))
    }

    /// The journal, opened if it is not. A file that is not a journal, or is too large, is removed and made again
    /// (warned): it is derived from the text and the primary's transfers, and `Journal::open` leaves it as it is.
    fn journal(&mut self) -> anyhow::Result<&mut Journal> {
        if self.journal.is_none() {
            made(&self.dir)?;
            let path = self.dir.join(JOURNAL);
            let limits = JournalLimits::default();
            let journal = match Journal::open(&path, limits) {
                Err(error @ (JournalError::NotAJournal | JournalError::TooLarge { .. })) => {
                    tracing::warn!(path = %path.display(), %error, "journal removed, made again");
                    fs::remove_file(&path)
                        .with_context(|| format!("removing `{}`", path.display()))?;
                    Journal::open(&path, limits)
                }
                opened => opened,
            }
            .with_context(|| format!("opening `{}`", path.display()))?;
            self.journal = Some(journal);
        }
        self.journal.as_mut().context("the journal was just opened")
    }

    /// Empties the journal. One that cannot be is warned of and left: it is derived data, and [`Disk::load`] empties
    /// a journal that does not start at the text, so the zone and its timers are kept all the same.
    fn clear_journal(&mut self) {
        let cleared = self
            .journal()
            .and_then(|journal| journal.clear().map_err(Into::into));
        if let Err(error) = cleared {
            tracing::warn!(dir = %self.dir.display(), error = format!("{error:#}"), "journal not emptied");
            self.journal = None;
        }
    }

    /// Writes `zone` as text, whole or not at all.
    fn write_text(&mut self, zone: &Zone) -> anyhow::Result<()> {
        made(&self.dir)?;
        let path = self.dir.join(ZONE);
        download::replace_with(&path, |out| write_zone(zone, out))
            .with_context(|| format!("writing `{}`", path.display()))?;
        self.text = Some(Serial::new(zone.soa().serial));
        Ok(())
    }

}

/// Makes `dir`, readable by its owner only, as the zone may be a private one: a new one is synced into its parent,
/// as is each parent made with it (`state_dir/zones` into `state_dir`), one that exists is tightened to `0700` (a
/// zone's files are the primary's, private or not). Shared by the secondary's directory and the updated
/// primary's (D216).
///
/// # Errors
///
/// A directory that cannot be made, tightened or synced.
pub(crate) fn made(dir: &Path) -> anyhow::Result<()> {
    let make = || -> io::Result<()> {
        if dir.is_dir() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
            }
            return Ok(());
        }
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        let missing: Vec<_> = dir.ancestors().take_while(|path| !path.exists()).collect();
        builder.create(dir)?;
        // A relative path's last parent is the empty path, the working directory, which cannot be opened.
        (missing.iter().filter_map(|path| path.parent()))
            .filter(|parent| !parent.as_os_str().is_empty())
            .try_for_each(download::sync_dir)
    };
    make().with_context(|| format!("making `{}`", dir.display()))
}

/// Writes `zone` to `out` in the presentation format (RFC 1035 §5), a record a line, names absolute, the SOA
/// first, as [`crate::zones::stored`] reads it back. The one writer of a secondary's text and of an updated
/// primary's (D216).
pub(crate) fn write_zone(zone: &Zone, out: &mut dyn io::Write) -> io::Result<()> {
    let mut out = BufWriter::new(out);
    let record = |name: &Name<'static>, ttl, rdata: &_| Record {
        name: name.clone(),
        class: zone.class(),
        ttl,
        rdata: Clone::clone(rdata),
    };
    let soa = zone.soa_rrset().map(|set| (zone.apex(), set));
    let others = zone.nodes().flat_map(|(name, node)| {
        let sets = node.rrsets().filter(|(rtype, _)| *rtype != RecordType::SOA);
        let sets = sets.map(|(_, set)| set).chain(node.signature_sets());
        sets.map(move |set| (name, set))
    });
    for (name, set) in soa.into_iter().chain(others) {
        {
            for rdata in set.rdatas() {
                writeln!(out, "{}", record(name, set.ttl(), rdata))?;
            }
        }
    }
    out.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_zone_directory_is_one_file_name_whatever_its_labels() {
        let zones = Path::new("/state/zones");
        let cases = [
            (".", "root"),
            ("Example.COM.", "example.com."),
            ("_tcp.my-zone.", "_tcp.my-zone."),
            (r"a\.b.\..", "a%2eb.%2e."),
            (r"\000\/\032.", "%00%2f%20."),
        ];
        for (apex, dir) in cases {
            let apex: Name<'static> = apex.parse().unwrap();
            assert_eq!(dir_of(zones, &apex), zones.join(dir), "{apex}");
        }
    }

    /// An apex of four labels of 63 octets, each written `%xx`, is over twice what a file name takes: its
    /// directory is cut and ended by a digest, one name for each apex still, and never a name another apex has.
    #[test]
    fn a_zone_directory_is_within_a_file_name_whatever_its_length() {
        let zones = Path::new("/state/zones");
        let label = |byte: u8| format!("\\{byte:03}").repeat(61);
        let apex = |first: u8| -> Name<'static> {
            let labels = [label(first), label(2), label(3), label(4)];
            format!("{}.", labels.join(".")).parse().unwrap()
        };
        let name = |apex: &Name<'_>| {
            let dir = dir_of(zones, apex);
            assert_eq!(dir.parent(), Some(zones));
            dir.file_name().unwrap().to_str().unwrap().to_owned()
        };
        let (one, other) = (name(&apex(1)), name(&apex(5)));
        assert_eq!(one.len(), KEPT + 1 + 2 * DIGEST, "{one}");
        assert!(one.starts_with("%01%01"), "{one}");
        assert_ne!(one, other);
        assert_eq!(one, name(&apex(1)));
        // At the limit, a name is kept as it is; one byte over, it is cut.
        let at = |escapes: usize| -> usize {
            let last = format!("{}{}", r"\.".repeat(escapes), "a".repeat(60 - escapes));
            let apex: Name<'static> = format!("{0}.{0}.{0}.{1}.", "a".repeat(63), last)
                .parse()
                .unwrap();
            name(&apex).len()
        };
        assert_eq!(at(1), NAME_MAX);
        assert_eq!(at(2), KEPT + 1 + 2 * DIGEST);
    }

    #[test]
    fn the_timers_read_back_and_nothing_else_does() {
        let kept = Kept {
            refreshed: 1_700_000_000,
            expires: u64::MAX,
        };
        assert_eq!(Kept::parse(&kept.text()), Some(kept));
        for text in [
            "",
            "refreshed 1\n",
            "refreshed 1\nexpires x\n",
            "expires 1\nrefreshed 1\n",
        ] {
            assert_eq!(Kept::parse(text), None, "{text:?}");
        }
        assert_eq!(Kept::parse("refreshed 1\nexpires 2\nmore\n"), None);
    }

    /// The zone in `testdata/authoritative/zones/<file>`, of apex `apex`.
    fn captured(apex: &str, file: &str) -> Zone {
        let path = dedens_testkit::path("authoritative/zones").join(file);
        crate::zones::stored(&apex.parse().unwrap(), &path).unwrap()
    }

    #[test]
    fn a_zone_written_reads_back_the_same() {
        let dir = tempfile::tempdir().unwrap();
        for (apex, file) in [
            (".", "root.zone"),
            ("zonetransfer.me.", "zonetransfer.me.zone"),
            ("example.", "nsec3_signed.zone"),
        ] {
            let zone = captured(apex, file);
            let mut disk = Disk::new(dir.path().join(file));
            let kept = Kept {
                refreshed: 1,
                expires: 2,
            };
            disk.full(&zone, kept).unwrap();
            let (read, timers) = Disk::new(dir.path().join(file))
                .load(&apex.parse().unwrap())
                .unwrap()
                .unwrap();
            assert_eq!(timers, kept);
            assert!(read == zone, "{file}");
        }
    }

    /// The zone of RFC 4035 Appendix A at serial `serial`, read from a copy in `dir`.
    fn example(dir: &Path, serial: u32) -> Zone {
        let text =
            fs::read_to_string(dedens_testkit::path("zones/rfc4035_appendix_a.zone")).unwrap();
        let text = text.replace("1081539377", &serial.to_string());
        let path = dir.join(format!("example-{serial}.zone"));
        fs::write(&path, text).unwrap();
        crate::zones::stored(&"example.".parse().unwrap(), &path).unwrap()
    }

    /// RFC 1995 §4: an IXFR's changesets are journaled and the text stays while the journal starts at it; the
    /// version read back is the text with the journal applied. A text the journal does not start at empties it.
    #[test]
    fn rfc1995_4_the_journal_brings_the_text_up_to_date() {
        let dir = tempfile::tempdir().unwrap();
        let (copies, files) = (dir.path().join("copies"), dir.path().join("zone"));
        fs::create_dir(&copies).unwrap();
        let apex: Name<'static> = "example.".parse().unwrap();
        let first = example(&copies, 1);
        let second = example(&copies, 2);
        let kept = Kept {
            refreshed: 0,
            expires: 1,
        };
        let mut disk = Disk::new(files.clone());
        disk.full(&first, kept).unwrap();
        let changeset = Zone::diff(&first, &second).unwrap();
        disk.incremental(&[changeset], &second, kept).unwrap();
        let text = crate::zones::stored(&apex, &files.join(ZONE)).unwrap();
        assert_eq!(text.soa().serial, 1, "the journal starts at the text");
        let (read, _) = Disk::new(files.clone()).load(&apex).unwrap().unwrap();
        assert!(read == second, "the text with the journal applied");

        let third = example(&copies, 3);
        disk.full(&third, kept).unwrap();
        drop(disk);
        let journal = || Journal::open(files.join(JOURNAL), JournalLimits::default()).unwrap();
        assert!(journal().is_empty(), "a full transfer empties the journal");
        let mut disk = Disk::new(files.clone());
        disk.full(&first, kept).unwrap();
        let changeset = Zone::diff(&first, &second).unwrap();
        disk.incremental(&[changeset], &second, kept).unwrap();
        drop(disk);
        fs::copy(copies.join("example-3.zone"), files.join(ZONE)).unwrap();
        let (read, _) = Disk::new(files.clone()).load(&apex).unwrap().unwrap();
        assert!(read == third, "the text alone");
        assert!(
            journal().is_empty(),
            "a journal not starting at the text is emptied"
        );
    }

    /// A journal file that is not one, or is over 2^30 bytes, is derived data: removed and made again, the zone and
    /// its timers kept, not an error that blocks them for good.
    #[test]
    fn a_journal_that_is_not_one_is_removed_and_made_again() {
        let dir = tempfile::tempdir().unwrap();
        let zone = example(dir.path(), 1);
        let kept = Kept {
            refreshed: 7,
            expires: 8,
        };
        let apex: Name<'static> = "example.".parse().unwrap();
        let spoilt: [&dyn Fn(&Path); 2] = [
            &|path| fs::write(path, "not a journal\n").unwrap(),
            &|path| {
                fs::File::create(path)
                    .unwrap()
                    .set_len((1 << 30) + 1)
                    .unwrap();
            },
        ];
        for spoil in spoilt {
            let files = tempfile::tempdir().unwrap();
            spoil(&files.path().join(JOURNAL));
            Disk::new(files.path().to_path_buf())
                .full(&zone, kept)
                .unwrap();
            let journal = Journal::open(files.path().join(JOURNAL), JournalLimits::default());
            assert!(journal.unwrap().is_empty(), "made again, empty");
            spoil(&files.path().join(JOURNAL));
            let (read, timers) = Disk::new(files.path().to_path_buf())
                .load(&apex)
                .unwrap()
                .unwrap();
            assert_eq!(read, zone);
            assert_eq!(timers, kept);
            let journal = Journal::open(files.path().join(JOURNAL), JournalLimits::default());
            assert!(journal.unwrap().is_empty(), "made again at the load");
        }
    }

    /// A first transfer killed mid-write leaves a `.part` and no text: the load removes it, and nothing else.
    #[test]
    fn a_part_file_of_a_first_transfer_is_swept_before_the_text_is_looked_for() {
        let dir = tempfile::tempdir().unwrap();
        let (part, other) = (
            dir.path().join("zone.AbC123.part"),
            dir.path().join("keep.part"),
        );
        fs::write(&part, "half").unwrap();
        fs::write(&other, "other").unwrap();
        let apex: Name<'static> = "example.".parse().unwrap();
        assert!(
            Disk::new(dir.path().to_path_buf())
                .load(&apex)
                .unwrap()
                .is_none()
        );
        assert!(!part.exists());
        assert!(other.exists());
    }

    /// A zone's directory is `0700` made or found, whatever the mode it had.
    #[cfg(unix)]
    #[test]
    fn a_zones_directory_is_private_made_or_found() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let (new, old) = (dir.path().join("new"), dir.path().join("old"));
        fs::create_dir(&old).unwrap();
        fs::set_permissions(&old, fs::Permissions::from_mode(0o755)).unwrap();
        // The parents made with it are as private.
        let deep = dir.path().join("deep/er");
        for files in [&new, &old, &deep] {
            Disk::new(files.clone())
                .timers(Kept {
                    refreshed: 1,
                    expires: 2,
                })
                .unwrap();
            let mode = fs::metadata(files).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o700, "{}", files.display());
        }
        let parent = fs::metadata(dir.path().join("deep")).unwrap();
        assert_eq!(parent.permissions().mode() & 0o777, 0o700);
    }

    /// A journal that cannot be opened at all (a directory in its place, as EACCES would) does not throw away the
    /// text and the timers at a load: a new transfer for every start would follow.
    #[test]
    fn a_journal_that_cannot_be_opened_is_loaded_without() {
        let dir = tempfile::tempdir().unwrap();
        let zone = example(dir.path(), 1);
        let files = tempfile::tempdir().unwrap();
        let kept = Kept {
            refreshed: 7,
            expires: 8,
        };
        Disk::new(files.path().to_path_buf())
            .full(&zone, kept)
            .unwrap();
        fs::remove_file(files.path().join(JOURNAL)).unwrap();
        fs::create_dir(files.path().join(JOURNAL)).unwrap();
        let apex: Name<'static> = "example.".parse().unwrap();
        let (read, timers) = Disk::new(files.path().to_path_buf())
            .load(&apex)
            .unwrap()
            .unwrap();
        assert_eq!((read, timers), (zone, kept));
    }

    /// A journal that cannot be opened at an IXFR does not stop the text and the timers from being kept: the text is
    /// written whole, with the new serial.
    #[test]
    fn the_text_and_the_timers_are_written_when_the_journal_cannot_be_opened() {
        let dir = tempfile::tempdir().unwrap();
        let (first, second) = (example(dir.path(), 1), example(dir.path(), 2));
        let files = tempfile::tempdir().unwrap();
        let apex: Name<'static> = "example.".parse().unwrap();
        let kept = Kept {
            refreshed: 7,
            expires: 8,
        };
        let mut disk = Disk::new(files.path().to_path_buf());
        disk.full(&first, kept).unwrap();
        fs::remove_file(files.path().join(JOURNAL)).unwrap();
        fs::create_dir(files.path().join(JOURNAL)).unwrap();
        let kept = Kept {
            refreshed: 9,
            expires: 10,
        };
        let changeset = Zone::diff(&first, &second).unwrap();
        // A new `Disk`, as after a restart: its journal is not opened yet.
        let mut disk = Disk::new(files.path().to_path_buf());
        disk.incremental(&[changeset], &second, kept).unwrap();
        let text = crate::zones::stored(&apex, &files.path().join(ZONE)).unwrap();
        assert_eq!(text.soa().serial, 2, "the text has the new serial");
        let timers = fs::read_to_string(files.path().join(TIMERS)).unwrap();
        assert_eq!(timers, kept.text());
    }

    /// A journal that cannot be emptied does not stop the text and the timers from being kept.
    #[test]
    fn the_timers_are_written_when_the_journal_cannot_be_emptied() {
        let dir = tempfile::tempdir().unwrap();
        let zone = example(dir.path(), 1);
        let files = tempfile::tempdir().unwrap();
        fs::create_dir(files.path().join(JOURNAL)).unwrap();
        let kept = Kept {
            refreshed: 7,
            expires: 8,
        };
        Disk::new(files.path().to_path_buf())
            .full(&zone, kept)
            .unwrap();
        let timers = fs::read_to_string(files.path().join(TIMERS)).unwrap();
        assert_eq!(timers, "refreshed 7\nexpires 8\n");
        assert!(files.path().join(ZONE).exists());
    }
}
