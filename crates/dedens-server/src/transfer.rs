//! Zone transfers out (D214): AXFR (RFC 5936) and IXFR (RFC 1995) answered as a stream of messages, each made when
//! the connection asks for it, from the version of the zone taken when the transfer began, and signed when the
//! request was (RFC 8945 §5.3.1).

use std::borrow::Cow;
use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::Arc;
use std::{iter, mem};

use dedens_proto::edns::{Edns, EdnsOption, ExtendedError, InfoCode};
use dedens_proto::{
    Flags, HEADER_LEN, Header, MAX_MESSAGE_LEN, Message, Question, Rcode, Record, Serial,
};
use dedens_tsig::ResponseSigner;
use dedens_zone::{At, Changeset, Zone};

use crate::pipeline::Pipeline;

/// The length a message of a transfer is filled to: 16383 bytes, the last offset a compression pointer reaches
/// (RFC 1035 §4.1.4), NSD's `AXFR_MAX_MESSAGE_LEN` (`axfr.c`), past which Knot starts a new message
/// (`KNOT_WIRE_PTR_MAX`, `axfr.c`, `ixfr.c`). A record longer alone gets a message of up to 65535 bytes.
pub const MESSAGE_LEN: usize = 16383;

/// The bytes a record takes in a message at least, besides its RDATA: its owner compressed to a pointer, then
/// type, class, TTL and RDATA length (RFC 1035 §4.1.3).
const RECORD_HEAD: usize = 2 + 10;

/// The changes that led to the version of a zone, oldest first, each from the version the one before ends at: what
/// an IXFR is answered from (RFC 1995 §4). A secondary whose serial none starts from gets the zone whole.
///
/// Bounded as Knot's journal by default: at most [`History::DEPTH`] changesets (`journal-max-depth`), and no more
/// records than the zone holds, past which the zone itself is the shorter answer (BIND's `max-ixfr-ratio`, 100%).
#[derive(Debug, Clone, Default)]
pub struct History {
    changesets: VecDeque<Arc<Changeset>>,
    /// The records of the changesets, their SOA records aside.
    records: usize,
}

impl History {
    /// How many changesets a history keeps: Knot's `journal-max-depth` default, as D207's journal.
    pub const DEPTH: usize = 20;

    /// The history after `changeset`, which leads to a version of `records` records, the oldest changesets dropped
    /// past the bounds. A changeset that does not start where the last ends starts the history again.
    #[must_use]
    pub fn with(mut self, changeset: Changeset, records: usize) -> Self {
        if self.tip().is_some_and(|tip| tip != changeset.from_serial()) {
            self = Self::default();
        }
        self.records += size(&changeset);
        self.changesets.push_back(Arc::new(changeset));
        while self.changesets.len() > Self::DEPTH || self.records > records {
            let Some(oldest) = self.changesets.pop_front() else {
                break;
            };
            self.records -= size(&oldest);
        }
        self
    }

    /// The serial the last changeset ends at; `None` for an empty history.
    #[must_use]
    pub fn tip(&self) -> Option<Serial> {
        self.changesets
            .back()
            .map(|changeset| changeset.to_serial())
    }

    /// How many changesets.
    #[must_use]
    pub fn len(&self) -> usize {
        self.changesets.len()
    }

    /// Whether there is none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.changesets.is_empty()
    }

    /// The changesets from the version of `serial` to that of `tip`, shared, not copied: a transfer condenses them
    /// (RFC 1995 §6) once its connection took its turn ([`Transfer::next`]). At least one; `None` when the history
    /// does not end at `tip` or has no changeset from `serial`.
    pub(crate) fn since(&self, serial: Serial, tip: Serial) -> Option<Vec<Arc<Changeset>>> {
        if self.tip() != Some(tip) {
            return None;
        }
        let at = self
            .changesets
            .iter()
            .position(|changeset| changeset.from_serial() == serial)?;
        Some(self.changesets.iter().skip(at).map(Arc::clone).collect())
    }
}

/// The one changeset that does what `changesets`, consecutive, do (RFC 1995 §6); none when they are not, or
/// when there are none. The only one is shared, not copied.
fn condensed(changesets: Vec<Arc<Changeset>>) -> Option<Arc<Changeset>> {
    let mut rest = changesets.into_iter();
    let first = rest.next()?;
    let mut rest = rest.peekable();
    if rest.peek().is_none() {
        return Some(first);
    }
    rest.try_fold(Changeset::clone(&first), |sofar, next| {
        sofar.condense(Changeset::clone(&next))
    })
    .ok()
    .map(Arc::new)
}

/// The records of `changeset`, its SOA records aside.
fn size(changeset: &Changeset) -> usize {
    changeset.removed().len() + changeset.added().len()
}

/// What a transfer sends.
#[derive(Debug)]
enum Body {
    /// AXFR, or IXFR in its AXFR form: the SOA, every other record, the SOA (RFC 5936 §2.2, RFC 1995 §4).
    Zone,
    /// IXFR: the new SOA, the old SOA and the records removed, the new SOA and the records added, the new SOA (RFC
    /// 1995 §4).
    Changes(Arc<Changeset>),
    /// IXFR whose changesets are not yet condensed into [`Body::Changes`]: the first [`Transfer::next`] does, once
    /// the connection took the transfer's turn (D214), and sends the zone instead when they do not condense. At
    /// least one.
    Pending(Vec<Arc<Changeset>>),
}

/// The record a transfer sends next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cursor {
    /// The opening SOA of [`Body::Zone`].
    Opening,
    /// A record of the zone's walk ([`Zone::transfer_records`]), or the closing SOA past the last.
    Walk(At),
    /// The record of [`Body::Changes`] at this index of its sequence.
    Change(usize),
    /// None: the transfer is whole.
    Done,
}

/// What [`Transfer::next`] made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum Next {
    /// Send `out[..len]`, then ask for the next.
    Message(usize),
    /// Nothing: the transfer is whole, the connection reads the next request.
    Ended,
    /// Nothing, and close the connection: the transfer cannot go on. The zone's transfer list no longer permits
    /// the client, the key the request was signed with is revoked, or the zone is no longer served (D211), or a
    /// record is longer than a message.
    Cut,
}

/// A zone transfer out: the version of the zone it began with, what it sends of it, and where it is.
///
/// Made by [`Pipeline::query`] as [`Step::Transfer`](crate::Step::Transfer) for an AXFR or IXFR over TCP or TLS
/// that the zone's access list permits (D211). The connection asks for each message with [`Transfer::next`], when
/// it has room for it, so that a slow reader holds one message and the zone's version, never the transfer.
#[derive(Debug)]
pub struct Transfer {
    zone: Arc<Zone>,
    /// The client's address, for the transfer list to permit it again at each message (D214).
    from: IpAddr,
    body: Body,
    cursor: Cursor,
    /// The header of each message: the request's ID and opcode, QR, AA and its RD (RFC 5936 §2.2.1).
    header: Header,
    question: Question<'static>,
    /// Ours, in every message when the request had one (RFC 9103 §6.3.4), with the request's cookie (D113).
    edns: Option<Edns<'static>>,
    signer: Option<ResponseSigner<'static>>,
    /// Whether no message was made yet: the first has the question (RFC 5936 §2.2.1).
    first: bool,
}

impl Transfer {
    /// The transfer of `zone` to the request of `header` and `question`, with `edns` in each message.
    pub(crate) fn new(
        zone: Arc<Zone>,
        changes: Option<Vec<Arc<Changeset>>>,
        from: IpAddr,
        (header, question): (Header, Question<'static>),
        edns: Option<Edns<'static>>,
    ) -> Self {
        let (body, cursor) = match changes {
            Some(changes) => (Body::Pending(changes), Cursor::Change(0)),
            None => (Body::Zone, Cursor::Opening),
        };
        Self {
            zone,
            from,
            body,
            cursor,
            header: Header {
                flags: header.flags & Flags::RD | Flags::QR | Flags::AA,
                rcode: Rcode::NOERROR,
                ..header
            },
            question,
            edns,
            signer: None,
            first: true,
        }
    }

    /// The same transfer, each message signed by `signer` (RFC 8945 §5.3.1).
    pub(crate) fn signed(mut self, signer: ResponseSigner<'static>) -> Self {
        self.signer = Some(signer);
        self
    }

    /// The zone, at the version sent.
    #[must_use]
    pub fn zone(&self) -> &Arc<Zone> {
        &self.zone
    }

    /// Whether the transfer sends the changes since the client's version (IXFR, RFC 1995 §4), not the zone: as
    /// made, for the first [`Transfer::next`] sends the zone if the changes do not condense.
    #[must_use]
    pub const fn incremental(&self) -> bool {
        matches!(self.body, Body::Changes(_) | Body::Pending(_))
    }

    /// Writes the next message into `out`, at least [`MAX_MESSAGE_LEN`] bytes for a record of any length to fit.
    ///
    /// Each message is filled to [`MESSAGE_LEN`], its names compressed within it (RFC 5936 §3.4); a record that
    /// alone does not fit gets one of its own, up to 65535 bytes. A signed request's messages are each signed, at
    /// the time `pipeline`'s clock reads, with the key the request was verified with while `pipeline` holds it.
    /// Each message asks `pipeline` again whether the zone's transfer list permits the client and the key (D211):
    /// a reload that revokes the key or the grant, or stops serving the zone, cuts the transfer at the next message.
    /// The clients the list permits are asked at each message, not once: a grant revoked is revoked.
    pub fn next(&mut self, pipeline: &Pipeline, out: &mut [u8]) -> Next {
        if self.cursor == Cursor::Done {
            return Next::Ended;
        }
        let key = self.signer.as_ref().map(ResponseSigner::key);
        if !pipeline.permits_transfer(self.zone.apex(), self.from, key) {
            return Next::Cut;
        }
        if let Body::Pending(pending) = &mut self.body {
            if let Some(changes) = condensed(mem::take(pending)) {
                self.body = Body::Changes(changes);
            } else {
                self.body = Body::Zone;
                self.cursor = Cursor::Opening;
            }
        }
        let now = match &self.signer {
            Some(signer) => match pipeline.signing_time(signer.key()) {
                Some(now) => Some(now),
                None => return Next::Cut,
            },
            None => None,
        };
        let tsig = self.signer.as_ref().map_or(0, |s| s.key().record_len());
        for (alone, limit) in [(false, MESSAGE_LEN), (true, MAX_MESSAGE_LEN)] {
            let limit = limit.min(out.len());
            let Some(room) = limit.checked_sub(tsig) else {
                return Next::Cut;
            };
            let Some((len, cursor)) = self.fill(&mut out[..room], alone) else {
                continue;
            };
            let len = match (&mut self.signer, now) {
                (Some(signer), Some(now)) => match signer.sign_in((&mut out[..limit], len), now) {
                    Ok(len) => len,
                    Err(_) => return Next::Cut,
                },
                _ => len,
            };
            self.cursor = cursor;
            self.first = false;
            return Next::Message(len);
        }
        Next::Cut
    }

    /// Writes into `out` the message of the records from the cursor that fit it, and returns its length and the
    /// cursor past them; `None` when not one fits. `alone`: the first record only, which does not fit
    /// a message of [`MESSAGE_LEN`]: the records after it go in the next.
    fn fill(&self, out: &mut [u8], alone: bool) -> Option<(usize, Cursor)> {
        let mut message = self.message(Rcode::NOERROR, None);
        let start = HEADER_LEN + message.edns.as_ref().map_or(0, Edns::wire_len);
        let (records, cursors): (Vec<_>, Vec<_>) =
            gather(self.records(), start, if alone { 0 } else { out.len() })
                .into_iter()
                .unzip();
        message.answer = records;
        let encoded = message.encode_truncated(out).ok()?;
        let fitted = message.answer.len() - encoded.dropped;
        let cursor = *cursors.get(fitted.checked_sub(1)?)?;
        // A transfer's message is never truncated: the records left out are the next message's (RFC 5936
        // §2.2.1).
        let [tc, _] = Flags::TC.bits().to_be_bytes();
        out[2] &= !tc;
        Some((encoded.len, cursor))
    }

    /// The records from the cursor on, each with the cursor past it.
    fn records(&self) -> Box<dyn Iterator<Item = (Record<'_>, Cursor)> + '_> {
        match (&self.body, self.cursor) {
            (Body::Zone, Cursor::Opening | Cursor::Walk(_)) => {
                let soa = self.zone.soa_record();
                let (opening, at) = match self.cursor {
                    Cursor::Walk(at) => (None, at),
                    _ => (
                        Some((soa.clone(), Cursor::Walk(At::default()))),
                        At::default(),
                    ),
                };
                let walk = self.zone.transfer_records(at);
                Box::new(
                    opening
                        .into_iter()
                        .chain(walk.map(|(record, at)| (record, Cursor::Walk(at))))
                        .chain(iter::once((soa, Cursor::Done))),
                )
            }
            (Body::Changes(changes), Cursor::Change(at)) => {
                let new = iter::once(changes.to_soa());
                let sequence = new
                    .clone()
                    .chain(iter::once(changes.from_soa()))
                    .chain(changes.removed())
                    .chain(new.clone())
                    .chain(changes.added())
                    .chain(new);
                let last = 3 + size(changes);
                Box::new(sequence.enumerate().skip(at).map(move |(n, record)| {
                    let cursor = if n == last {
                        Cursor::Done
                    } else {
                        Cursor::Change(n + 1)
                    };
                    (borrowed(record), cursor)
                }))
            }
            _ => Box::new(iter::empty()),
        }
    }

    /// The message with no record yet, of `rcode` and the extended `error` if any: the question in the first only.
    fn message(&self, rcode: Rcode, error: Option<InfoCode>) -> Message<'_> {
        let mut edns = self.edns.clone();
        if let (Some(edns), Some(code)) = (&mut edns, error) {
            edns.options.push(EdnsOption::Ede(ExtendedError {
                code,
                text: Cow::Borrowed(""),
            }));
        }
        let mut message = Message {
            header: self.header,
            edns,
            ..Message::default()
        };
        if self.first || rcode != Rcode::NOERROR {
            message.questions.push(self.question.clone());
        }
        if message.set_rcode(rcode).is_err() {
            message.header.rcode = Rcode::SERVFAIL;
        }
        message
    }

    /// Writes into `out` the one message that answers the request instead of the transfer, `rcode` and the extended
    /// `error` if any, signed as [`Transfer::next`] signs, and returns its length: for the limits of the
    /// connection, such as the transfers a server runs at once (RFC 9103 §6.3.3). `None` when it cannot be
    /// written or signed.
    #[must_use]
    pub fn refuse(
        mut self,
        pipeline: &Pipeline,
        (rcode, error): (Rcode, Option<InfoCode>),
        out: &mut [u8],
    ) -> Option<usize> {
        self.header.flags = self.header.flags.without(Flags::AA);
        let limit = out.len().min(MAX_MESSAGE_LEN);
        let tsig = self.signer.as_ref().map_or(0, |s| s.key().record_len());
        let len = self
            .message(rcode, error)
            .encode(&mut out[..limit.checked_sub(tsig)?])
            .ok()?;
        match &mut self.signer {
            Some(signer) => {
                let now = pipeline.signing_time(signer.key())?;
                signer.sign_in((&mut out[..limit], len), now).ok()
            }
            None => Some(len),
        }
    }
}

/// The first of `records` and those after it whose least lengths add up to `limit` at most, from `start`: the
/// least length of a record is its owner as a pointer and its RDATA as written, which is its length but for names
/// in RDATA compressed (RFC 1035 §4.1.4); the encoding keeps those that fit. A bound for speed: a transfer's
/// records are millions. The first is gathered whatever its length, for the caller to see it does not fit.
fn gather<'r>(
    records: impl Iterator<Item = (Record<'r>, Cursor)>,
    start: usize,
    limit: usize,
) -> Vec<(Record<'r>, Cursor)> {
    let mut gathered = Vec::new();
    let mut least = start;
    for (record, cursor) in records {
        least += RECORD_HEAD + record.rdata.wire().len();
        if least > limit && !gathered.is_empty() {
            break;
        }
        gathered.push((record, cursor));
    }
    gathered
}

/// `record`, borrowed.
fn borrowed<'r>(record: &'r Record<'_>) -> Record<'r> {
    Record {
        name: record.name.reborrow(),
        class: record.class,
        ttl: record.ttl,
        rdata: record.rdata.reborrow(),
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use dedens_proto::rdata::RData;
    use dedens_proto::{Class, Name, RecordType, Ttl};
    use dedens_zone::{Limits, Source};

    use super::*;
    use crate::{Action, Authoritative, Grant, Network, Stage, ZoneAccess};

    /// The zone of RFC 1035 §5.3.
    fn isi() -> Arc<Zone> {
        let text = std::fs::read(dedens_testkit::path("zones/rfc1035_isi.zone")).expect("the file");
        let source = Source {
            name: "isi",
            text: &text,
            default_ttl: Some(Ttl::from_wire(3600)),
        };
        let mut include = |_: &str| {
            std::fs::read(dedens_testkit::path("zones/rfc1035_isi_mailboxes.zone"))
                .map_err(|e| e.to_string())
        };
        let origin = "isi.edu.".parse().expect("a name");
        let loaded = Zone::load(origin, source, &mut include, &Limits::default());
        Arc::new(loaded.expect("a zone").zone)
    }

    /// The SOA of `zone` at `serial`, its primary the root when `odd`.
    fn soa(zone: &Zone, serial: u32, odd: bool) -> Record<'static> {
        let mut soa = zone.soa().clone();
        soa.serial = serial;
        if odd {
            soa.mname = Name::root();
        }
        let data = RData::Soa(soa);
        Record::new(zone.apex().clone(), zone.class(), zone.soa_ttl(), &data)
    }

    /// The changesets of serial 1 to 2 and 2 to 3, the second starting from another SOA than the first ends at
    /// when `odd`, each adding a record.
    fn changesets(zone: &Zone, odd: bool) -> [Changeset; 2] {
        let added = |n: u8| {
            let data = RData::A(Ipv4Addr::new(192, 0, 2, n));
            vec![Record::new(
                zone.apex().clone(),
                zone.class(),
                Ttl::from_wire(60),
                &data,
            )]
        };
        [
            Changeset::new(soa(zone, 1, false), soa(zone, 2, false), vec![], added(1)),
            Changeset::new(soa(zone, 2, odd), soa(zone, 3, false), vec![], added(2)),
        ]
        .map(|changeset| changeset.expect("a changeset"))
    }

    /// The client of the transfers of the tests.
    const CLIENT: &str = "192.0.2.53";

    fn ixfr(zone: &Arc<Zone>, changes: Option<Vec<Arc<Changeset>>>) -> Transfer {
        let question = Question::new(zone.apex().clone(), RecordType::IXFR);
        let request = (Header::default(), question);
        let from = CLIENT.parse().expect("an address");
        Transfer::new(Arc::clone(zone), changes, from, request, None)
    }

    /// A pipeline that serves `zone` and permits transfers of it to [`CLIENT`].
    fn serving(zone: &Arc<Zone>) -> Pipeline {
        let network: Network = format!("{CLIENT}/32").parse().expect("a network");
        let access = ZoneAccess::default().with(Action::Transfer, [Grant::new([network], None)]);
        let stage = Authoritative::guarded([(Arc::clone(zone), access)]).expect("one zone");
        Pipeline::new(vec![Stage::Authoritative(stage)])
    }

    #[test]
    fn the_history_gives_its_changesets_shared_not_copied() {
        let zone = isi();
        let [first, second] = changesets(&zone, false);
        let history = History::default().with(first, 100).with(second, 100);
        let since = |serial: u32| history.since(Serial::new(serial), Serial::new(3));
        let shared = since(1).expect("both");
        assert_eq!(shared.len(), 2);
        assert!(Arc::ptr_eq(&shared[0], &history.changesets[0]));
        assert!(Arc::ptr_eq(&shared[1], &history.changesets[1]));
        assert_eq!(since(2).expect("the second").len(), 1);
        assert!(since(3).is_none());
        assert!(history.since(Serial::new(1), Serial::new(2)).is_none());
    }

    #[test]
    fn the_changesets_are_condensed_by_the_first_message_not_before() {
        let zone = isi();
        let [first, second] = changesets(&zone, false);
        let pending = vec![Arc::new(first), Arc::new(second)];
        let mut transfer = ixfr(&zone, Some(pending));
        assert!(matches!(&transfer.body, Body::Pending(p) if p.len() == 2));
        let mut out = vec![0; MAX_MESSAGE_LEN];
        assert!(matches!(
            transfer.next(&serving(&zone), &mut out),
            Next::Message(_)
        ));
        let Body::Changes(changes) = &transfer.body else {
            unreachable!("not condensed: {:?}", transfer.body);
        };
        assert_eq!(
            (changes.from_serial(), changes.to_serial()),
            (Serial::new(1), Serial::new(3))
        );
        assert_eq!(changes.added().len(), 2);
    }

    #[test]
    fn changesets_that_do_not_condense_send_the_zone() {
        let zone = isi();
        let [first, second] = changesets(&zone, true);
        let pending = vec![Arc::new(first), Arc::new(second)];
        let mut transfer = ixfr(&zone, Some(pending));
        assert!(transfer.incremental());
        let mut out = vec![0; MAX_MESSAGE_LEN];
        let Next::Message(len) = transfer.next(&serving(&zone), &mut out) else {
            unreachable!("no message");
        };
        assert!(!transfer.incremental());
        let message = Message::decode(&out[..len]).expect("a message").message;
        assert_eq!(message.answer.len(), zone.record_count() + 1);
        assert_eq!(message.answer[0], zone.soa_record());
    }

    /// `count` A records of the root, each at least 16 bytes in a message: 12 and its 4 of RDATA.
    fn addresses(count: u32) -> Vec<(Record<'static>, Cursor)> {
        (0..count)
            .map(|n| {
                let data = RData::A(Ipv4Addr::from(n));
                let record = Record::new(Name::root(), Class::IN, Ttl::ZERO, &data);
                (record, Cursor::Change(n as usize))
            })
            .collect()
    }

    fn gathered(count: u32, start: usize, limit: usize) -> usize {
        gather(addresses(count).into_iter(), start, limit).len()
    }

    #[test]
    fn the_records_gathered_for_a_message_add_up_to_its_room_and_no_more() {
        // 6 records of 16 bytes are 96: they fit 96 bytes, a seventh does not.
        assert_eq!(gathered(100, 0, 96), 6);
        assert_eq!(gathered(100, 0, 95), 5);
        // The start is the header's and the OPT's.
        assert_eq!(gathered(100, 23, 96), 4);
        assert_eq!(gathered(100, 0, 160), 10);
        // Fewer records than the room.
        assert_eq!(gathered(3, 0, 1000), 3);
        assert_eq!(gathered(0, 0, 1000), 0);
    }

    #[test]
    fn the_first_record_is_gathered_however_long_and_alone_when_the_limit_is_zero() {
        assert_eq!(gathered(100, 0, 10), 1);
        assert_eq!(gathered(100, 0, 0), 1);
    }
}
