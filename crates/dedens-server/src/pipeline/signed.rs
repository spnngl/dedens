//! Signed requests (D211): the TSIG of a request checked before the core's own checks, whatever its opcode (RFC
//! 8945 §5.2), its failures answered as §5.3.2 says, and the reply to a signed request signed with its key (§5.3).

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

use dedens_proto::edns::InfoCode;
use dedens_proto::{Message, Name, Query, Rcode};
use dedens_tsig::{Key, Keyring, Refusal, Request, ResponseSigner, SignError, verify_request};

use super::finish::reply;
use super::{Step, Updating};
use crate::reply::Client;
use crate::validate::Clock;

/// The keys requests are verified with, and the clock their times are checked against (Unix seconds).
#[derive(Clone)]
pub(super) struct Keys {
    ring: Keyring,
    clock: Clock,
    replays: Arc<Replays>,
}

/// The most requests of one key [`Replays`] remembers.
const REPLAYS_PER_KEY: usize = 1024;

/// The signed UPDATE requests the server admitted lately, by key: the MAC of each, until the time it could be
/// replayed to the last, and what became of it (D216). A request verifies within its Fudge of its Time Signed,
/// either side (RFC 8945 §5.2.3), so a copy of one verifies until its Time Signed plus its Fudge: twice the Fudge
/// after the server first sees it at most. The MAC covers the request's ID and its records, so only the same bytes
/// are a copy, which a client resends when it has no reply (BIND's `nsupdate` does, after 3 s).
#[derive(Default)]
struct Replays(Mutex<HashMap<Name<'static>, Seen>>);

/// The requests of one key, oldest first: the time each can be replayed until, its MAC, and its [`Answer`].
type Seen = VecDeque<(u64, Box<[u8]>, Answer)>;

/// What became of a request admitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answer {
    /// The update waits for the thread making it: a copy is dropped, the client keeps waiting for the reply.
    Pending,
    /// The update was made, and answered with this RCODE and extended error: a copy is answered the same, and not
    /// made again.
    Made(Rcode, Option<InfoCode>),
}

impl Replays {
    /// What became of `request` if it is seen already, at `now`; else it is remembered, [`Answer::Pending`], and
    /// `None`. The `REPLAYS_PER_KEY` that a key's requests go past in a window forget the oldest, which could then
    /// be replayed: a key's holder who makes more than that has a signed request of his own to send instead.
    fn see(&self, request: &Request<'_>, now: u64) -> Option<Answer> {
        let mut keys = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let seen = keys.entry(request.key().name().clone()).or_default();
        seen.retain(|(until, ..)| *until >= now);
        if let Some((.., answer)) = seen.iter().find(|(_, mac, _)| **mac == *request.mac()) {
            return Some(*answer);
        }
        if seen.len() == REPLAYS_PER_KEY {
            seen.pop_front();
        }
        let until = request
            .time_signed()
            .saturating_add(u64::from(request.fudge()));
        seen.push_back((until, request.mac().into(), Answer::Pending));
        None
    }

    /// Records that `request`, remembered, was answered `rcode` and `error`.
    fn made(&self, request: &Request<'_>, rcode: Rcode, error: Option<InfoCode>) {
        let mut keys = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let found = keys
            .get_mut(request.key().name())
            .and_then(|seen| seen.iter_mut().find(|(_, mac, _)| **mac == *request.mac()));
        if let Some((.., answer)) = found {
            *answer = Answer::Made(rcode, error);
        }
    }
}

impl fmt::Debug for Keys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Keys")
            .field("keys", &self.ring.len())
            .finish_non_exhaustive()
    }
}

/// The key a request was verified as signed with (RFC 8945 §5.2). Only the pipeline's verification makes one
/// ([`Pipeline::verified_key`](super::Pipeline::verified_key)), with its own keyring and clock, so what asks who may
/// do what ([`ZoneAccess::permits`](crate::ZoneAccess::permits)) is never given a key found by the name a request
/// claims, or verified against another keyring or time.
#[derive(Debug, Clone, Copy)]
pub struct VerifiedKey<'k>(&'k Key);

impl<'k> VerifiedKey<'k> {
    /// The key.
    #[must_use]
    pub const fn key(self) -> &'k Key {
        self.0
    }
}

/// A request verified as signed, at the time `verified`: its reply is signed with its key at the time `now` it is
/// made, which is the same for a request answered at once.
pub(super) struct Signed<'k> {
    request: Request<'k>,
    replays: &'k Replays,
    verified: u64,
    now: u64,
}

impl Keys {
    pub(super) fn new(keys: Keyring, clock: Clock) -> Self {
        Self {
            ring: keys,
            clock,
            replays: Arc::default(),
        }
    }

    /// These keys remembering the requests `previous` did, a reload not forgetting them.
    pub(super) fn replaying(mut self, previous: &Self) -> Self {
        self.replays = Arc::clone(&previous.replays);
        self
    }

    pub(super) const fn keyring(&self) -> &Keyring {
        &self.ring
    }

    /// The key of the request `wire`, signed with one of the keys and verified at the clock's time; `None` for a
    /// request that is unsigned or that does not verify.
    pub(super) fn verified_key(&self, wire: &[u8]) -> Option<VerifiedKey<'_>> {
        let request = verify_request(&self.ring, wire, (self.clock)()).ok()??;
        Some(VerifiedKey(request.key()))
    }

    /// Checks the TSIG of the request `wire`, which `query` read, from `client`, if it has one: `Ok(None)` when it
    /// has none, with no read of the clock and no second walk of the message. A TSIG that is not alone and last or
    /// is malformed is answered FORMERR, unsigned (RFC 8945 §5.2); an unknown key or a wrong MAC NOTAUTH, unsigned,
    /// BADKEY or BADSIG in the TSIG; a time outside the fudge or a truncated MAC NOTAUTH, signed, BADTIME or
    /// BADTRUNC (§5.2.1 to §5.2.4, §5.3.2). The error is written into `out`. The time it is verified at is the
    /// clock's, or `at` for a request verified before, to answer it: the one that made the update and its reply may
    /// be seconds apart, and the reply is not BADTIME of a window the request was in.
    pub(super) fn verify(
        &self,
        (query, wire): (&Query<'_>, &[u8]),
        client: &Client<'_>,
        out: &mut [u8],
        at: Option<u64>,
    ) -> Result<Option<Signed<'_>>, Step> {
        if !query.has_tsig() {
            return Ok(None);
        }
        let now = (self.clock)();
        let verified = at.unwrap_or(now);
        match verify_request(&self.ring, wire, verified) {
            Ok(request) => Ok(request.map(|request| Signed {
                request,
                replays: &self.replays,
                verified,
                now,
            })),
            Err(Refusal::Format(_)) => Err(reply(client, Message::default(), Rcode::FORMERR, out)),
            Err(Refusal::NotAuth(not_auth)) => {
                let len = client.reply(Message::default(), Rcode::NOTAUTH, None, out);
                Err(seal(client, len, out, |message| {
                    not_auth.sign_in(message, now)
                }))
            }
        }
    }

    /// The key of the keyring that has the name and the algorithm of `key`, a request's verified at an earlier
    /// pipeline: the one this pipeline would verify it with; `None` once a reload revoked it (D211, D214). A reload
    /// keeps a key only unchanged.
    pub(super) fn running(&self, key: &Key) -> Option<VerifiedKey<'_>> {
        let kept = self.ring.get(key.name())?;
        (kept.algorithm() == key.algorithm()).then_some(VerifiedKey(kept))
    }

    /// The time to sign a message with `key` at, the clock's; `None` unless [`Keys::running`].
    pub(super) fn signing_time(&self, key: &Key) -> Option<u64> {
        self.running(key).map(|_| (self.clock)())
    }
}

impl<'k> Signed<'k> {
    /// The update `updating` of this request, admitted unless the server saw it already (D216), its MAC the
    /// same, and not made again: a copy of one waiting for its reply is dropped, the client's wait goes on; a copy
    /// of one made is answered what the first was, RCODE and extended error, signed now. The time the request was
    /// verified at is kept for the reply.
    pub(super) fn admit(
        &self,
        mut updating: Box<Updating>,
        client: &Client<'_>,
        out: &mut [u8],
    ) -> Step {
        match self.replays.see(&self.request, self.now) {
            None => {
                updating.verified_at(self.verified);
                Step::Update(updating)
            }
            Some(Answer::Pending) => Step::Drop,
            Some(Answer::Made(rcode, error)) => {
                let Some(len) = client.reply(Message::default(), rcode, error, out) else {
                    return Step::Drop;
                };
                self.seal(client, len, out)
            }
        }
    }

    /// Records that the update of this request was made and answered `rcode` and `error`, for the copies of it.
    pub(super) fn made(&self, rcode: Rcode, error: Option<InfoCode>) {
        self.replays.made(&self.request, rcode, error);
    }

    /// The key the request is signed with.
    pub(super) const fn key(&self) -> VerifiedKey<'k> {
        VerifiedKey(self.request.key())
    }

    /// The reply of `len` bytes in `out` to `client`, signed (RFC 8945 §5.3).
    pub(super) fn seal(&self, client: &Client<'_>, len: usize, out: &mut [u8]) -> Step {
        seal(client, Some(len), out, |message| {
            self.request.signer().sign_in(message, self.now)
        })
    }

    /// The signer of the response to the request, which a transfer keeps for its messages (RFC 8945 §5.3.1).
    pub(super) fn signer(&self) -> ResponseSigner<'static> {
        self.request.signer().into_owned()
    }
}

/// The reply to a signed request past the zones (D211): REFUSED with EDE 20 (Not Authoritative, RFC 8914 §4.21),
/// for a later stage answers from upstream, later, and its reply is not ours to sign. `None` for an unsigned
/// request, which goes on.
pub(super) fn past_zones(client: &Client<'_>, out: &mut [u8]) -> Option<Step> {
    client.key()?;
    let len = client.reply(
        Message::default(),
        Rcode::REFUSED,
        Some(InfoCode::NOT_AUTHORITATIVE),
        out,
    );
    Some(len.map_or(Step::Drop, Step::Reply))
}

/// The reply of `len` bytes in `out` to `client`, signed in place by `sign`. Dropped when the record does not fit
/// the reply's limit: the replies keep room for it ([`Client::with_key`]), but for the errors of an unknown key,
/// whose names are the request's.
fn seal(
    client: &Client<'_>,
    len: Option<usize>,
    out: &mut [u8],
    sign: impl FnOnce((&mut [u8], usize)) -> Result<usize, SignError>,
) -> Step {
    let Some(len) = len else {
        return Step::Drop;
    };
    let limit = client.limit().min(out.len());
    sign((&mut out[..limit], len)).map_or(Step::Drop, Step::Reply)
}
