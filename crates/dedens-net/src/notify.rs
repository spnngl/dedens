//! The client side of NOTIFY (RFC 1996, D217): a primary telling a secondary that its zone changed, so that the
//! secondary asks for its SOA at once rather than at its refresh (§3.11). [`notify`] sends the request over UDP
//! (§3.4), the same again every [`Retries::wait`] until a response is accepted ([`answer`]), [`Retries::sends`]
//! times at most (§3.6); the caller sends one per secondary and zone, again for a newer serial.

#![deny(clippy::disallowed_methods)]

use std::net::SocketAddr;
use std::time::Duration;
use std::{future, io};

use compio::BufResult;
use dedens_proto::{
    Class, Flags, Header, Message, Name, Opcode, Question, Rcode, Record, RecordType,
};
use dedens_tsig::{Key, ResponseVerifier, SignError, Verified, sign_request};

use crate::io::{Io, Udp};
use crate::transfer::after;
use crate::udp::{MAX_DATAGRAM, unspecified};

/// How a request goes again (RFC 1996 §3.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Retries {
    /// The wait for a response before the request goes again: 3 s, NSD's `XFRD_NOTIFY_RETRY_TIMOUT`
    /// (`xfrd-notify.h`). BIND waits 5 s before its second try (`notify_send_toaddr`, `lib/dns/notify.c`); §3.6
    /// suggests 60 s, which would keep a secondary that lost the first datagram a minute behind.
    pub wait: Duration,
    /// The sends at most: 5, NSD's `notify-retry` default (`options.c`) and §3.6's "reasonable default" of
    /// retransmissions; BIND tries twice over UDP, then TCP. A secondary that answers none is told at the next
    /// serial, and refreshes at its timer meanwhile.
    pub sends: u32,
}

impl Default for Retries {
    fn default() -> Self {
        Self {
            wait: Duration::from_secs(3),
            sends: 5,
        }
    }
}

/// How a secondary answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answered {
    /// NOERROR: it knows (RFC 1996 §4.7).
    Acknowledged,
    /// NOTIMP: it takes no NOTIFY, which ends the exchange as an acknowledgement does (§3.12).
    NotImplemented,
}

/// Why a secondary was not told.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum NotifyError {
    /// No random ID for the request.
    #[error("no randomness")]
    Random(#[source] io::Error),
    /// The request cannot be signed.
    #[error("cannot sign the request")]
    Sign(#[source] SignError),
    /// The UDP socket cannot be opened.
    #[error("cannot open a UDP socket")]
    Socket(#[source] io::Error),
    /// After [`Retries::sends`], no response accepted; the last error answered, if any.
    #[error("no answer accepted{}", .0.map_or_else(String::new, |rcode| format!(", the last {rcode}")))]
    Unanswered(Option<Rcode>),
}

/// Tells the secondary at `target` that the zone of apex `soa`'s owner is now at `soa`, the request signed with
/// `key` if any (RFC 8945): over UDP, sent again as `retries` says. A datagram that is not
/// an [`answer`] to it is waited past, as a send or receive error is until the next send: anyone can send one, and
/// the real response may follow.
///
/// # Errors
///
/// [`NotifyError`]; [`NotifyError::Unanswered`] once the sends ran out.
pub async fn notify<N: Io>(
    io: &N,
    target: SocketAddr,
    soa: &Record<'static>,
    key: Option<&Key>,
    retries: Retries,
) -> Result<Answered, NotifyError> {
    let mut id = [0; 2];
    io.random(&mut id).map_err(NotifyError::Random)?;
    let id = u16::from_be_bytes(id);
    let mut wire = request(soa, id);
    let mut verifier = key
        .map(|key| sign_request(key, &mut wire, io.unix_time()))
        .transpose()
        .map_err(NotifyError::Sign)?;
    let udp = io
        .udp_bind(unspecified(target))
        .await
        .map_err(NotifyError::Socket)?;
    udp.connect(target).await.map_err(NotifyError::Socket)?;
    let mut last = None;
    for _ in 0..retries.sends {
        let deadline = after(io, retries.wait);
        let BufResult(sent, _) = udp.send(wire.clone()).await;
        // The result is only logged: no binding the build without `tracing` would leave unused (D30).
        if sent.is_err() {
            debug!(%target, error = ?sent, "notify not sent");
            let _ = io.timeout_at(deadline, future::pending::<()>()).await;
            continue;
        }
        while let Ok(BufResult(received, response)) = io
            .timeout_at(deadline, udp.recv(Vec::with_capacity(MAX_DATAGRAM)))
            .await
        {
            if received.is_err() {
                // A port unreachable comes back as one, and would come again at once.
                debug!(%target, error = ?received, "notify response not received");
                let _ = io.timeout_at(deadline, future::pending::<()>()).await;
                break;
            }
            match answer(&response, id, &soa.name, verifier.as_mut(), io.unix_time()) {
                Some(Rcode::NOERROR) => return Ok(Answered::Acknowledged),
                Some(Rcode::NOTIMP) => return Ok(Answered::NotImplemented),
                // NSD sends again too (`xfrd_handle_notify_reply`): a secondary loading the zone may refuse it.
                Some(rcode) => {
                    debug!(%target, %rcode, "notify answered");
                    last = Some(rcode);
                    let _ = io.timeout_at(deadline, future::pending::<()>()).await;
                    break;
                }
                None => {
                    trace!(%target, "not a response to the notify, waiting on");
                }
            }
        }
    }
    Err(NotifyError::Unanswered(last))
}

/// The NOTIFY of `id` for the zone of apex `soa`'s owner, with `soa` in the answer section, as Knot and NSD send it
/// (§3.7, a hint the secondary may trust no more than any datagram): opcode NOTIFY, AA, one question of type SOA
/// (§4.5), no EDNS.
///
/// # Panics
///
/// Never for an SOA of names within the 255 bytes of a name: the request is under 1024 bytes.
#[must_use]
pub fn request(soa: &Record<'static>, id: u16) -> Vec<u8> {
    let message = Message {
        header: Header {
            id,
            flags: Flags::AA,
            opcode: Opcode::NOTIFY,
            rcode: Rcode::NOERROR,
        },
        questions: vec![Question::new(soa.name.clone(), RecordType::SOA)],
        answer: vec![soa.clone()],
        ..Message::default()
    };
    let mut wire = vec![0; 1024];
    let len = message
        .encode(&mut wire)
        .expect("a question and an SOA of names of 255 bytes at most fit in 1024 bytes");
    wire.truncate(len);
    wire
}

/// The RCODE of `response` when it answers the NOTIFY of `id` for `apex` (RFC 1996 §3.6): a response of that ID
/// and opcode which repeats its question, verified by `verifier` at `now` when the request was signed (RFC 8945
/// §5.4); `None` for any other datagram, to wait past. A refusal of the verifier leaves it as it was, for the real
/// response.
#[must_use]
pub fn answer(
    response: &[u8],
    id: u16,
    apex: &Name<'_>,
    verifier: Option<&mut ResponseVerifier<'_>>,
    now: u64,
) -> Option<Rcode> {
    let header = Header::peek(response)?;
    if header.id != id || !header.flags.contains(Flags::QR) || header.opcode != Opcode::NOTIFY {
        return None;
    }
    let message = Message::decode(response).ok()?.message;
    let question = message.questions.first()?;
    if message.questions.len() != 1
        || question.name != *apex
        || question.qtype != RecordType::SOA
        || question.qclass != Class::IN
    {
        return None;
    }
    if let Some(verifier) = verifier {
        verifier
            .verify(response, now)
            .ok()
            .filter(|verified| *verified == Verified::Signed)?;
    }
    Some(message.rcode())
}
