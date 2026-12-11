//! Domain names (RFC 1035 §3.1, §4.1.4; RFC 4343).

use core::cmp::Ordering;
use core::fmt;
use core::hash::{Hash, Hasher};
use core::net::IpAddr;
use core::str::FromStr;
use std::sync::Arc;

#[cfg(verus_only)]
use vstd::prelude::*;

use crate::error::{DecodeError, DecodeErrorKind, EncodeError};
use crate::header::HEADER_LEN;
use crate::text::{self, TextError, TextErrorKind};
use crate::wire::{Reader, Writer};

/// Longest name in wire form, length bytes and root label included (RFC 1035 §2.3.4).
#[cfg_attr(verus_only, verus_verify)]
pub const MAX_NAME_LEN: usize = 255;
/// Longest label (RFC 1035 §2.3.4).
pub const MAX_LABEL_LEN: usize = 63;
/// Most labels in a name, the root not counted: each takes 2 bytes at least, and the root 1, of [`MAX_NAME_LEN`]
/// (RFC 1035 §2.3.4).
#[cfg_attr(verus_only, verus_verify)]
pub const MAX_LABELS: usize = MAX_NAME_LEN / 2;
/// Room for any [`Name::key`]: two key bytes for each wire byte. The longest key is 504 bytes: four labels of 63,
/// 63, 63 and 61 bytes of 0 or 1, each byte written as two and each label ended by one (`name::tests`), so this is
/// a bound with 6 bytes to spare, not a tight one.
pub const MAX_KEY_LEN: usize = 2 * MAX_NAME_LEN;
/// Most compression pointers followed in one name: one per label of the longest name.
#[cfg_attr(verus_only, verus_verify)]
const MAX_POINTERS: usize = MAX_LABELS;

/// A label that cannot be part of a [`Name`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum NameError {
    /// A label with no byte; only the root label is empty, and it is implicit.
    #[error("empty label")]
    EmptyLabel,
    /// A label longer than 63 bytes.
    #[error("label longer than 63 bytes")]
    LabelTooLong,
    /// A name longer than 255 bytes in wire form.
    #[error("name longer than 255 bytes")]
    NameTooLong,
}

/// An absolute domain name, borrowed from the message it was decoded from or owned (D7).
///
/// Labels are arbitrary bytes (RFC 2181 §11) and keep the case they were written in; equality and hashing ignore
/// ASCII case (RFC 4343 §3), whatever the representation. The name is always valid: labels of 1 to 63 bytes, at
/// most 255 bytes in total uncompressed, ending in the root label.
#[derive(Clone)]
pub struct Name<'a>(Repr<'a>);

#[derive(Clone)]
enum Repr<'a> {
    /// The uncompressed wire form, a slice of a message or a constant.
    Slice(&'a [u8]),
    /// The uncompressed wire form, built or copied.
    Owned(Box<[u8]>),
    /// The uncompressed wire form, shared by the clones: those of the names of a zone, copied with no allocation
    /// when a version is made from the last (D231).
    Shared(Arc<[u8]>),
    /// A name with compression pointers starting at `start` in `msg`, checked when it was decoded; `len` is the
    /// length of its uncompressed wire form.
    Packed { msg: &'a [u8], start: u16, len: u8 },
}

// A shared name keeps the size the owned one had (D231): the `Arc<[u8]>` is a fat pointer like the `Box<[u8]>`.
#[cfg(target_pointer_width = "64")]
const _: () = assert!(size_of::<Name<'static>>() == 24);

impl<'a> Name<'a> {
    /// The root, `.`.
    #[must_use]
    pub const fn root() -> Self {
        Self(Repr::Slice(&[0]))
    }

    /// A name from its labels, most specific first, without the root label.
    ///
    /// # Errors
    ///
    /// [`NameError`] when a label is empty or longer than 63 bytes, or the name longer than 255 bytes.
    pub fn from_labels<'l, I>(labels: I) -> Result<Name<'static>, NameError>
    where
        I: IntoIterator<Item = &'l [u8]>,
    {
        let mut wire = Vec::new();
        for label in labels {
            if label.is_empty() {
                return Err(NameError::EmptyLabel);
            }
            let len = u8::try_from(label.len())
                .ok()
                .filter(|&len| usize::from(len) <= MAX_LABEL_LEN)
                .ok_or(NameError::LabelTooLong)?;
            if wire.len() + label.len() + 2 > MAX_NAME_LEN {
                return Err(NameError::NameTooLong);
            }
            wire.push(len);
            wire.extend_from_slice(label);
        }
        wire.push(0);
        Ok(Name(Repr::Owned(wire.into_boxed_slice())))
    }

    /// The uncompressed wire form, ending in the root label: the bytes the name holds, or, for a name decoded
    /// with compression pointers, a copy into `buf`.
    #[must_use]
    pub fn to_wire<'s>(&'s self, buf: &'s mut [u8; MAX_NAME_LEN]) -> &'s [u8] {
        let (msg, start) = match &self.0 {
            Repr::Slice(wire) => return wire,
            Repr::Owned(wire) => return wire,
            Repr::Shared(wire) => return wire,
            Repr::Packed { msg, start, .. } => (*msg, usize::from(*start)),
        };
        unpack(msg, start, buf)
    }

    /// The uncompressed wire form copied to the front of `buf`, for a caller that changes it: a name stored
    /// uncompressed is copied once, with no second buffer to zero as [`Name::to_wire`] needs.
    pub fn copy_wire<'b>(&self, buf: &'b mut [u8; MAX_NAME_LEN]) -> &'b mut [u8] {
        let wire = &mut buf[..self.wire_len()];
        match &self.0 {
            Repr::Slice(flat) => wire.copy_from_slice(flat),
            Repr::Owned(flat) => wire.copy_from_slice(flat),
            Repr::Shared(flat) => wire.copy_from_slice(flat),
            Repr::Packed { msg, start, .. } => {
                wire.copy_from_slice(unpack(msg, usize::from(*start), &mut [0; MAX_NAME_LEN]));
            }
        }
        wire
    }

    /// The uncompressed wire form when it is stored as is.
    pub(crate) fn flat(&self) -> Option<&[u8]> {
        match &self.0 {
            Repr::Slice(wire) => Some(wire),
            Repr::Owned(wire) => Some(wire),
            Repr::Shared(wire) => Some(wire),
            Repr::Packed { .. } => None,
        }
    }

    /// Whether both names have the same uncompressed wire form, case included: `==` ignores case (RFC 4343), name
    /// compression must not (D10).
    pub(crate) fn same_wire(&self, other: &Name<'_>) -> bool {
        match (&self.0, &other.0) {
            // Two names whose labels start at the same place of the same message: the owners of one RRset in a
            // decoded message, each a pointer to the same name.
            (
                Repr::Packed { msg, start, .. },
                Repr::Packed {
                    msg: m, start: s, ..
                },
            ) if core::ptr::eq(*msg, *m) && first_label(msg, *start) == first_label(m, *s) => true,
            _ => match (self.flat(), other.flat()) {
                (Some(a), Some(b)) => a == b,
                _ => self.wire_len() == other.wire_len() && self.labels().eq(other.labels()),
            },
        }
    }

    /// Whether the name was decoded with compression pointers, so it borrows labels from elsewhere in its message.
    pub(crate) const fn is_packed(&self) -> bool {
        matches!(self.0, Repr::Packed { .. })
    }

    /// Length of the uncompressed wire form.
    #[must_use]
    pub fn wire_len(&self) -> usize {
        match &self.0 {
            Repr::Slice(wire) => wire.len(),
            Repr::Owned(wire) => wire.len(),
            Repr::Shared(wire) => wire.len(),
            Repr::Packed { len, .. } => usize::from(*len),
        }
    }

    /// Whether this is the root.
    #[must_use]
    pub fn is_root(&self) -> bool {
        self.wire_len() == 1
    }

    /// The labels, most specific first, without the root label.
    #[must_use]
    pub fn labels(&self) -> Labels<'_> {
        match &self.0 {
            Repr::Slice(wire) => Labels::new(wire, 0),
            Repr::Owned(wire) => Labels::new(wire, 0),
            Repr::Shared(wire) => Labels::new(wire, 0),
            Repr::Packed { msg, start, .. } => Labels::new(msg, usize::from(*start)),
        }
    }

    /// Number of labels, without the root label.
    #[must_use]
    pub fn label_count(&self) -> usize {
        self.labels().count()
    }

    /// Number of labels a signature of this owner counts, its Labels field (RFC 4034 §3.1.3): without the root
    /// label nor a leading `*`. One that counts fewer signs a wildcard expansion (RFC 4035 §5.3.2).
    #[must_use]
    pub fn signed_label_count(&self) -> usize {
        let starred = self.labels().next() == Some(b"*".as_slice());
        self.label_count() - usize::from(starred)
    }

    /// Whether this name is `zone` or below it, whatever the case (RFC 4343).
    #[must_use]
    pub fn is_within(&self, zone: &Name<'_>) -> bool {
        let (labels, depth) = (self.label_count(), zone.label_count());
        labels >= depth
            && self
                .labels()
                .skip(labels - depth)
                .zip(zone.labels())
                .all(|(a, b)| a.eq_ignore_ascii_case(b))
    }

    /// The name without its first label, or `None` for the root.
    #[must_use]
    pub fn parent(&self) -> Option<Name<'static>> {
        let count = self.label_count();
        (count > 0).then(|| self.ancestor(count - 1))
    }

    /// The last `count` labels: the ancestor of that depth, or this name itself when it has no more.
    ///
    /// # Panics
    ///
    /// Never: a suffix of a valid name is a valid name.
    #[must_use]
    pub fn ancestor(&self, count: usize) -> Name<'static> {
        Name::from_labels(self.labels().skip(self.label_count().saturating_sub(count)))
            .expect("a suffix of a valid name is a valid name")
    }

    /// The wildcard `*.name` (RFC 4592 §2.1.1).
    ///
    /// # Errors
    ///
    /// [`NameError::NameTooLong`] when this name leaves no room for the label: no such wildcard exists.
    pub fn wildcard(&self) -> Result<Name<'static>, NameError> {
        Name::from_labels(core::iter::once(&b"*"[..]).chain(self.labels()))
    }

    /// How many labels, counted from the root, this name and `other` share, whatever the case.
    #[must_use]
    pub fn shared_labels(&self, other: &Name<'_>) -> usize {
        if let (Some(a), Some(b)) = (self.flat(), other.flat()) {
            return (RootFirst::new(a).zip(RootFirst::new(b)))
                .take_while(|(x, y)| x.eq_ignore_ascii_case(y))
                .count();
        }
        let (pairs, _) = self.aligned(other);
        // Leaf first: the labels shared from the root are the run of equal pairs at the end.
        pairs.fold(0, |shared, (x, y)| {
            if x.eq_ignore_ascii_case(y) {
                shared + 1
            } else {
                0
            }
        })
    }

    /// The lookup key: the labels from the root, lowercased, each ended by a 0 byte, and the bytes 0 and 1 within
    /// one written `1 1` and `1 2`. Keys compare as byte strings in canonical order (RFC 4034 §6.1), the order
    /// of `Name::cmp`, so a sorted table of keys is searched by `memcmp` (D206). The root's key is empty.
    ///
    /// Knot's `knot_dname_lf` ends each label the same way with no escape: there `a\000.` sorts before `x.a.`,
    /// which canonical order puts first.
    #[must_use]
    pub fn key<'b>(&self, buf: &'b mut [u8; MAX_KEY_LEN]) -> &'b [u8] {
        // Written from the end of `buf` back, in one pass over the labels, leaf first: no label offsets to gather
        // for a pass from the root, and a name with pointers read in its message.
        let mut len = 0;
        let mut slots = buf.iter_mut().rev();
        let mut put = |byte| {
            let slot = slots.next();
            debug_assert!(slot.is_some(), "a key is at most {MAX_KEY_LEN} bytes");
            if let Some(slot) = slot {
                *slot = byte;
                len += 1;
            }
        };
        for label in self.labels() {
            // The label's end: below every byte a label is written with, so a label sorts before the longer
            // ones it starts.
            put(0);
            for &byte in label.iter().rev() {
                if byte <= 1 {
                    put(byte + 1);
                    put(1);
                } else {
                    put(byte.to_ascii_lowercase());
                }
            }
        }
        buf.get(MAX_KEY_LEN - len..).unwrap_or_default()
    }

    /// The labels of this name and of `other` as many from the root, paired leaf first, and how the counts of
    /// labels compare: the walk for a name with pointers, which has no wire form to index (see [`RootFirst`]).
    fn aligned<'s, 'o>(
        &'s self,
        other: &'o Name<'_>,
    ) -> (impl Iterator<Item = (&'s [u8], &'o [u8])>, Ordering) {
        let (ours, theirs) = (self.label_count(), other.label_count());
        let common = ours.min(theirs);
        let pairs = (self.labels().skip(ours - common)).zip(other.labels().skip(theirs - common));
        (pairs, ours.cmp(&theirs))
    }

    /// The same name, owning its bytes.
    #[must_use]
    pub fn into_owned(self) -> Name<'static> {
        match self.0 {
            Repr::Owned(wire) => Name(Repr::Owned(wire)),
            Repr::Shared(wire) => Name(Repr::Shared(wire)),
            _ if self.is_root() => Name::root(),
            _ => Name(Repr::Owned(Box::from(self.to_wire(&mut [0; MAX_NAME_LEN])))),
        }
    }

    /// The same name, its bytes shared by its clones, which then allocate nothing: as a zone holds its names, so
    /// that a version made from the last copies them for a count (D231).
    #[must_use]
    pub fn into_shared(self) -> Name<'static> {
        match self.0 {
            Repr::Shared(wire) => Name(Repr::Shared(wire)),
            _ if self.is_root() => Name::root(),
            _ => Name(Repr::Shared(Arc::from(
                self.to_wire(&mut [0; MAX_NAME_LEN]),
            ))),
        }
    }

    /// The same name borrowing this one's bytes, as a server answers with names of its zone without a copy.
    #[must_use]
    pub fn reborrow(&self) -> Name<'_> {
        Name(match &self.0 {
            Repr::Slice(wire) => Repr::Slice(wire),
            Repr::Owned(wire) => Repr::Slice(wire),
            Repr::Shared(wire) => Repr::Slice(wire),
            Repr::Packed { msg, start, len } => Repr::Packed {
                msg,
                start: *start,
                len: *len,
            },
        })
    }

    /// The name a reverse lookup of `addr` asks for, in lowercase: the four octets of an IPv4 address in decimal,
    /// last first, under `in-addr.arpa` (RFC 1035 §3.5); the 32 nibbles of an IPv6 address in hexadecimal,
    /// low-order first, under `ip6.arpa` (RFC 3596 §2.5, RFC 3152).
    #[must_use]
    pub fn reverse(addr: IpAddr) -> Name<'static> {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        // The IPv6 form: 32 one-nibble labels, `ip6`, `arpa` and the root.
        let mut wire = Vec::with_capacity(32 * 2 + 4 + 5 + 1);
        match addr {
            IpAddr::V4(v4) => {
                for &octet in v4.octets().iter().rev() {
                    let digits = [
                        b'0' + octet / 100,
                        b'0' + octet / 10 % 10,
                        b'0' + octet % 10,
                    ];
                    let len: u8 = match octet {
                        0..=9 => 1,
                        10..=99 => 2,
                        _ => 3,
                    };
                    wire.push(len);
                    wire.extend_from_slice(&digits[3 - usize::from(len)..]);
                }
                wire.extend_from_slice(b"\x07in-addr\x04arpa\x00");
            }
            IpAddr::V6(v6) => {
                for &octet in v6.octets().iter().rev() {
                    let [low, high] = [octet & 0xF, octet >> 4].map(|n| HEX[usize::from(n)]);
                    wire.extend_from_slice(&[1, low, 1, high]);
                }
                wire.extend_from_slice(b"\x03ip6\x04arpa\x00");
            }
        }
        Name(Repr::Owned(wire.into_boxed_slice()))
    }

    /// Reads a name at the reader's position, following compression pointers (RFC 1035 §4.1.4); the name borrows
    /// from the message.
    ///
    /// The reader ends after the name's first pointer, or after its root label when it has none. A pointer must
    /// point strictly before the start of the name being read, and each pointer strictly before the previous
    /// target: that rules out loops without a counter.
    ///
    /// # Errors
    ///
    /// [`DecodeError`] when the name runs past the reader, is longer than 255 bytes, has a pointer that does not
    /// point backwards, or a reserved label type.
    pub(crate) fn decode(r: &mut Reader<'a>) -> Result<Self, DecodeError> {
        Self::decode_with(r, true)
    }

    /// Reads a name that must not be compressed, as in new RDATA types (RFC 3597 §4, RFC 9460 §2.2).
    ///
    /// # Errors
    ///
    /// [`DecodeError`] as [`Name::decode`], and for any compression pointer.
    pub(crate) fn decode_uncompressed(r: &mut Reader<'a>) -> Result<Self, DecodeError> {
        Self::decode_with(r, false)
    }

    /// Reads `wire`, nothing but a name that is not compressed, as the RDATA of a DNAME (RFC 6672 §2.1); the name
    /// borrows from `wire`, and nothing is allocated.
    ///
    /// # Errors
    ///
    /// [`DecodeError`] when `wire` is not exactly one name: it ends early, the name is longer than 255 bytes, a
    /// compression pointer is in it, or bytes follow it.
    pub fn from_uncompressed(wire: &'a [u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(wire);
        let name = Self::decode_uncompressed(&mut r)?;
        if r.is_empty() {
            Ok(name)
        } else {
            Err(r.error(DecodeErrorKind::Invalid("bytes after a name")))
        }
    }

    fn decode_with(r: &mut Reader<'a>, pointers: bool) -> Result<Self, DecodeError> {
        let msg = r.message();
        let start = r.position();
        let Scanned {
            next,
            len,
            compressed,
        } = scan(msg, start, r.end(), pointers)?;
        r.set_position(next);
        let repr = if compressed {
            let len = u8::try_from(len).map_err(|_| DecodeError {
                offset: start,
                kind: DecodeErrorKind::NameTooLong,
            })?;
            match u16::try_from(start) {
                Ok(start) => Repr::Packed { msg, start, len },
                // Only past the 65535 bytes of a DNS message, in a larger buffer: copied out.
                Err(_) => Repr::Owned(Box::from(unpack(msg, start, &mut [0; MAX_NAME_LEN]))),
            }
        } else {
            Repr::Slice(msg.get(start..next).unwrap_or_default())
        };
        Ok(Self(repr))
    }

    /// Writes the name uncompressed; see [`Writer::put_name_compressed`] for the names RFC 1035 allows to compress.
    ///
    /// # Errors
    ///
    /// [`EncodeError::BufferFull`] when it does not fit.
    pub(crate) fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        w.put_bytes(self.to_wire(&mut [0; MAX_NAME_LEN]))
    }
}

/// A name read by [`scan`].
#[cfg_attr(verus_only, verus_verify)]
struct Scanned {
    /// Where the reader resumes: after the name's first pointer, or after its root label when it has none.
    next: usize,
    /// The name's length uncompressed, its root label included.
    len: usize,
    /// Whether the name has a compression pointer.
    compressed: bool,
}

/// Reads the name at `start` in `msg`, whose input ends at `end`, as [`Name::decode`] tells, compression pointers
/// refused unless `pointers`.
///
/// Verus proves it (D180), for any input: it ends, never panics nor overflows, and a name it returns ends past
/// `start`, within `end`, is 1 to 255 bytes long uncompressed, and is `msg[start..next]` when not compressed. So
/// [`Name::decode_with`]'s fallbacks never run. The name is the one the spec function `uncompressed` reads at
/// `start`, so [`unpack`] copies it out.
#[cfg_attr(verus_only, verus_spec(scanned =>
    requires
        start <= end <= msg.len(),
        // True of any slice; Verus does not know it.
        msg.len() <= isize::MAX,
    ensures
        scanned matches Ok(s) ==> start < s.next <= end && 1 <= s.len <= MAX_NAME_LEN
            && (!s.compressed ==> s.next == start + s.len),
        scanned matches Ok(s) ==> (uncompressed(msg@, start as int, start as int) matches Some(w)
            && w.len() == s.len && (!s.compressed ==> w == msg@.subrange(start as int, s.next as int))),
))]
fn scan(msg: &[u8], start: usize, end: usize, pointers: bool) -> Result<Scanned, DecodeError> {
    let mut limit = end;
    let mut bound = start;
    let mut pos = start;
    // Where the reader resumes, set at the first pointer.
    let mut resume = None;
    let mut len = 0;
    let mut hops = 0;
    // Each label moves `pos` on towards `limit`; each pointer moves `bound` back.
    #[cfg_attr(verus_only, verus_spec(
        invariant
            end <= msg.len() <= isize::MAX,
            bound <= pos <= limit <= end,
            len <= MAX_NAME_LEN,
            hops <= MAX_POINTERS,
            resume matches Some(next) ==> limit <= start && start + 2 <= next <= end,
            resume is None ==> limit == end && bound == start && pos == start + len,
        invariant_except_break
            len < MAX_NAME_LEN,
            // The name read so far, followed by the rest from `pos`, is the whole name.
            uncompressed(msg@, pos as int, bound as int) matches Some(rest) ==> (
                uncompressed(msg@, start as int, start as int) matches Some(w) && w.len() == len + rest.len()
                    && (resume is None ==> w == msg@.subrange(start as int, pos as int) + rest)),
        ensures
            1 <= len,
            uncompressed(msg@, start as int, start as int) matches Some(w) && w.len() == len
                && (resume is None ==> w == msg@.subrange(start as int, pos as int)),
        decreases bound, limit - pos,
    ))]
    loop {
        let first = match msg.get(pos) {
            Some(&b) if pos < limit => b,
            _ => return Err(past(resume, pos)),
        };
        match first & 0xC0 {
            0x00 => {
                let after = pos + 1 + usize::from(first);
                if after > limit {
                    return Err(past(resume, pos));
                }
                if first != 0 && len + usize::from(first) + 2 > MAX_NAME_LEN {
                    let kind = DecodeErrorKind::NameTooLong;
                    return Err(DecodeError { offset: pos, kind });
                }
                #[cfg(verus_only)]
                proof! { if resume is None { joined(msg@, start as int, pos as int, after as int); } }
                len += after - pos;
                pos = after;
                if first == 0 {
                    break;
                }
            }
            0xC0 if !pointers => {
                let kind = DecodeErrorKind::Invalid(
                    "compression pointer in a name that must not be compressed",
                );
                return Err(DecodeError { offset: pos, kind });
            }
            0xC0 => {
                let second = match msg.get(pos + 1) {
                    Some(&b) if pos + 1 < limit => b,
                    _ => return Err(past(resume, pos)),
                };
                #[cfg(verus_only)]
                proof! { offset_is_pointer(first, second); }
                let target = usize::from(first & 0x3F) << 8 | usize::from(second);
                // Backward pointers rule out loops, the hop count rules out long chains of them: a name has at
                // most 127 labels, each worth at most one pointer. Offsets count from the start of the message,
                // so a name is never in its 12-byte header.
                hops += 1;
                if target < HEADER_LEN || target >= bound || hops > MAX_POINTERS {
                    return Err(DecodeError {
                        offset: pos,
                        kind: DecodeErrorKind::BadPointer,
                    });
                }
                resume.get_or_insert(pos + 2);
                // The name pointed to was written before this one, so it ends where this one starts: it cannot
                // run into the bytes that point to it.
                limit = bound;
                bound = target;
                pos = target;
            }
            _ => {
                return Err(DecodeError {
                    offset: pos,
                    kind: DecodeErrorKind::ReservedLabelType,
                });
            }
        }
    }
    Ok(match resume {
        Some(next) => Scanned {
            next,
            len,
            compressed: true,
        },
        None => Scanned {
            next: pos,
            len,
            compressed: false,
        },
    })
}

/// A name read past its limit at `offset`: the end of the input, or, after a pointer (`resume` set), the end of
/// the prior name it points to.
#[cfg_attr(verus_only, verus_verify)]
fn past(resume: Option<usize>, offset: usize) -> DecodeError {
    let kind = if resume.is_some() {
        DecodeErrorKind::BadPointer
    } else {
        DecodeErrorKind::UnexpectedEnd
    };
    DecodeError { offset, kind }
}

#[cfg(verus_only)]
verus! {

/// The name at `pos` in `msg` uncompressed, as RFC 1035 §4.1.4 reads it: labels, each a length byte whose two
/// high bits are 0 and that many bytes, up to the root label (a zero length) or up to a pointer (two high bits 1)
/// to the rest of the name, at the offset of its other 14 bits. The RFC's pointers go to a prior occurrence; here,
/// as decoding requires (D9), below `bound`: the name's start, then the previous pointer's target. `None` for
/// any other bytes. Lengths over 255 bytes (RFC 1035 §2.3.4) are left to the callers.
spec fn uncompressed(msg: Seq<u8>, pos: int, bound: int) -> Option<Seq<u8>>
    decreases bound, msg.len() - pos,
{
    if pos < 0 || pos >= msg.len() {
        None
    } else if msg[pos] & 0xC0 == 0x00 && msg[pos] == 0 {
        Some(seq![0u8])
    } else if msg[pos] & 0xC0 == 0x00 {
        let after = pos + 1 + msg[pos] as int;
        if after > msg.len() {
            None
        } else {
            match uncompressed(msg, after, bound) {
                Some(rest) => Some(msg.subrange(pos, after) + rest),
                None => None,
            }
        }
    } else if msg[pos] & 0xC0 == 0xC0 && pos + 1 < msg.len() {
        let target = offset(msg[pos], msg[pos + 1]);
        if 0 <= target < bound {
            uncompressed(msg, target, target)
        } else {
            None
        }
    } else {
        None
    }
}

/// The labels from `start` to `pos`, then those from `pos` to `after`, are those from `start` to `after`, whatever
/// name follows.
proof fn joined(msg: Seq<u8>, start: int, pos: int, after: int)
    requires
        0 <= start <= pos <= after <= msg.len(),
    ensures
        forall|rest: Seq<u8>| #[trigger] (msg.subrange(start, after) + rest)
            == msg.subrange(start, pos) + (msg.subrange(pos, after) + rest),
{
    assert forall|rest: Seq<u8>| #[trigger] (msg.subrange(start, after) + rest)
        == msg.subrange(start, pos) + (msg.subrange(pos, after) + rest) by {
        assert(msg.subrange(start, after) + rest =~= msg.subrange(start, pos) + (msg.subrange(pos, after) + rest));
    }
}

/// The runs [`unpack`] has copied: `single`, or `buf` up to `len`.
spec fn runs(single: Option<&[u8]>, buf: Seq<u8>, len: usize) -> Seq<u8> {
    match single {
        Some(run) => run@,
        None => buf.subrange(0, len as int),
    }
}

/// The offset a pointer of bytes `first`, `second` holds: the 14 bits after its two high bits.
spec fn offset(first: u8, second: u8) -> int {
    (first & 0x3F) as int * 256 + second as int
}

/// The bit operations of the code compute [`offset`].
proof fn offset_is_pointer(first: u8, second: u8)
    ensures
        ((first & 0x3F) as usize) << 8 | (second as usize) == offset(first, second),
{
    assert(((first & 0x3F) as usize) << 8 | (second as usize)
        == ((first & 0x3F) as usize) * 256 + (second as usize)) by (bit_vector);
}

} // verus!

/// Where the first label of the name at `start` in `msg` lies, past the pointers it starts with; decoding
/// checked that each points before the previous one.
fn first_label(msg: &[u8], start: u16) -> usize {
    let mut pos = usize::from(start);
    while let [high, low, ..] = msg.get(pos..).unwrap_or_default()
        && high & 0xC0 == 0xC0
    {
        let target = usize::from(high & 0x3F) << 8 | usize::from(*low);
        if target >= pos {
            break;
        }
        pos = target;
    }
    pos
}

/// The uncompressed wire form of the name with compression pointers at `start` in `msg`, decoded and checked
/// before; see [`Name::to_wire`].
///
/// Verus proves it (D180): for a name [`scan`] accepted, it returns the name RFC 1035 §4.1.4 reads there
/// (`uncompressed`), and never panics nor overflows.
#[cfg_attr(verus_only, verus_spec(wire =>
    requires
        msg.len() <= isize::MAX,
        uncompressed(msg@, start as int, start as int) matches Some(w) && w.len() <= MAX_NAME_LEN,
    ensures
        uncompressed(msg@, start as int, start as int) == Some(wire@),
))]
fn unpack<'s>(msg: &'s [u8], start: usize, buf: &'s mut [u8; MAX_NAME_LEN]) -> &'s [u8] {
    // The runs of labels between pointers, the last one ending in the root label. A single non-empty run,
    // as for a name that is only a pointer, is returned in place; several are copied into `buf`.
    let mut single: Option<&[u8]> = None;
    let mut len = 0;
    let mut run = start;
    let mut pos = start;
    // The runs copied so far (`single`, or `buf` up to `len`), the labels of this run up to `pos`, then the rest
    // of the name from `pos` are the whole name.
    #[cfg_attr(verus_only, verus_spec(
        invariant
            msg.len() <= isize::MAX,
            run <= pos <= msg.len(),
            single is Some ==> len == 0,
            len <= MAX_NAME_LEN,
            uncompressed(msg@, start as int, start as int) matches Some(w) && w.len() <= MAX_NAME_LEN,
        invariant_except_break
            uncompressed(msg@, pos as int, run as int) matches Some(rest)
                && uncompressed(msg@, start as int, start as int).unwrap()
                    == runs(single, buf@, len) + msg@.subrange(run as int, pos as int) + rest,
        ensures
            uncompressed(msg@, start as int, start as int).unwrap() == runs(single, buf@, len),
            runs(single, buf@, len).len() >= 1,
        decreases run, msg.len() - pos,
    ))]
    while let Some(&first) = msg.get(pos) {
        let pointer = first & 0xC0 == 0xC0;
        if first != 0 && !pointer {
            #[cfg(verus_only)]
            proof! {
                let after = pos + 1 + first as int;
                let rest = uncompressed(msg@, after, run as int).unwrap();
                let done = runs(single, buf@, len);
                assert(done + msg@.subrange(run as int, pos as int) + (msg@.subrange(pos as int, after) + rest)
                    =~= done + msg@.subrange(run as int, after) + rest);
            }
            pos += 1 + usize::from(first);
            continue;
        }
        let end = if pointer { pos } else { pos + 1 };
        let labels = msg.get(run..end).unwrap_or_default();
        #[cfg(verus_only)]
        proof_decl! {
            let ghost done = runs(single, buf@, len);
            let ghost whole = uncompressed(msg@, pos as int, run as int).unwrap();
            let ghost rest = if pointer { whole } else { Seq::empty() };
            assert(done + msg@.subrange(run as int, pos as int) + whole =~= done + labels@ + rest);
        }
        if !labels.is_empty() {
            if len == 0 && single.is_none() {
                single = Some(labels);
            } else {
                if let Some(first_run) = single.take() {
                    len = append(buf, len, first_run);
                }
                len = append(buf, len, labels);
            }
        }
        #[cfg(verus_only)]
        proof! { assert(runs(single, buf@, len) =~= done + labels@); }
        if !pointer {
            break;
        }
        // Decoding checked that each pointer points before the previous one.
        let low = msg.get(pos + 1).copied().unwrap_or_default();
        #[cfg(verus_only)]
        proof! { offset_is_pointer(first, low); }
        let target = usize::from(first & 0x3F) << 8 | usize::from(low);
        if target >= run {
            break;
        }
        run = target;
        pos = target;
        #[cfg(verus_only)]
        proof! {
            let done = runs(single, buf@, len);
            assert(done + rest =~= done + msg@.subrange(run as int, pos as int) + rest);
        }
    }
    match single {
        Some(wire) => wire,
        // Verus proves `len` within `buf` and the name never empty.
        None => buf.get(..len).unwrap_or(&[0]),
    }
}

/// Copies `part` into `buf` at `len`, returning the new length; a name never overflows `buf`.
#[cfg_attr(verus_only, verus_spec(end =>
    requires
        len + part.len() <= MAX_NAME_LEN,
    ensures
        end == len + part.len(),
        final(buf)@.subrange(0, end as int) == old(buf)@.subrange(0, len as int) + part@,
))]
fn append(buf: &mut [u8; MAX_NAME_LEN], len: usize, part: &[u8]) -> usize {
    let end = len + part.len();
    if let Some(dst) = buf.get_mut(len..end) {
        dst.copy_from_slice(part);
    }
    end
}

/// Iterator over the labels of a [`Name`], following the compression pointers of a decoded one (RFC 1035 §4.1.4).
#[derive(Debug, Clone)]
pub struct Labels<'n> {
    buf: &'n [u8],
    pos: usize,
    /// Pointers must go strictly below this, as when decoding, so iteration always ends.
    bound: usize,
}

impl<'n> Labels<'n> {
    const fn new(buf: &'n [u8], start: usize) -> Self {
        Self {
            buf,
            pos: start,
            bound: start,
        }
    }
}

impl<'n> Iterator for Labels<'n> {
    type Item = &'n [u8];

    fn next(&mut self) -> Option<&'n [u8]> {
        loop {
            let &len = self.buf.get(self.pos)?;
            match len & 0xC0 {
                0x00 if len != 0 => {
                    let start = self.pos + 1;
                    let end = start + usize::from(len);
                    let label = self.buf.get(start..end)?;
                    self.pos = end;
                    return Some(label);
                }
                0xC0 => {
                    let &low = self.buf.get(self.pos + 1)?;
                    let target = usize::from(len & 0x3F) << 8 | usize::from(low);
                    if target >= self.bound {
                        return None;
                    }
                    self.bound = target;
                    self.pos = target;
                }
                // The root label, or a reserved type a checked name never holds.
                _ => {
                    self.pos = self.buf.len();
                    return None;
                }
            }
        }
    }
}

impl<'b> PartialEq<Name<'b>> for Name<'_> {
    fn eq(&self, other: &Name<'b>) -> bool {
        if let (Some(a), Some(b)) = (self.flat(), other.flat()) {
            // Length bytes are at most 63, below `A`, so lowercasing the whole wire form only touches letters.
            // Equal names nearly always have the same case: comparing the bytes first is faster.
            return a == b || a.eq_ignore_ascii_case(b);
        }
        if self.wire_len() != other.wire_len() {
            return false;
        }
        let mut theirs = other.labels();
        self.labels()
            .all(|a| theirs.next().is_some_and(|b| a.eq_ignore_ascii_case(b)))
            && theirs.next().is_none()
    }
}

impl Eq for Name<'_> {}

/// Canonical order (RFC 4034 §6.1): label by label from the root, each label as lowercase unsigned bytes, a name
/// that runs out of labels first. It agrees with [`Eq`]: names equal whatever the case compare equal.
impl Ord for Name<'_> {
    fn cmp(&self, other: &Self) -> Ordering {
        if let (Some(a), Some(b)) = (self.flat(), other.flat()) {
            let (a, b) = (RootFirst::new(a), RootFirst::new(b));
            let depths = a.len().cmp(&b.len());
            return (a.zip(b))
                .map(|(x, y)| canonical_label(x, y))
                .find(|ord| ord.is_ne())
                .unwrap_or(depths);
        }
        let (pairs, depths) = self.aligned(other);
        // Leaf first: the last pair that differs is the nearest the root, the one that orders the names.
        pairs
            .map(|(x, y)| canonical_label(x, y))
            .filter(|ord| ord.is_ne())
            .last()
            .unwrap_or(depths)
    }
}

/// Order of two labels as lowercase unsigned bytes (RFC 4034 §6.1): bytes that are equal need no lowercasing, and
/// labels of one name nearly always differ from another's at their first byte or not at all.
fn canonical_label(a: &[u8], b: &[u8]) -> Ordering {
    for (x, y) in a.iter().zip(b) {
        if x != y {
            let ord = x.to_ascii_lowercase().cmp(&y.to_ascii_lowercase());
            if ord.is_ne() {
                return ord;
            }
        }
    }
    a.len().cmp(&b.len())
}

/// The labels of an uncompressed wire form from the root, read through the offset of each: the walk canonical
/// comparison takes (RFC 4034 §6.1) with no labels copied or reversed. A name with pointers is not read so: its
/// offsets would need two bytes each and its copy a buffer to clear, either slower on the bench machine than
/// [`Name::aligned`]'s walks (`docs/benchmarks.md`).
struct RootFirst<'w> {
    wire: &'w [u8],
    /// Offset of each label's length byte, most specific first; the first `left` are still to read. A byte
    /// each, as a wire form is at most 255 bytes: the array costs as little to clear as it can.
    starts: [u8; MAX_LABELS],
    left: usize,
}

impl<'w> RootFirst<'w> {
    fn new(wire: &'w [u8]) -> Self {
        let mut starts = [0; MAX_LABELS];
        let mut left = 0;
        let mut at = 0;
        while let Some(&len) = wire.get(at)
            && len != 0
            && let Some(slot) = starts.get_mut(left)
            && let Ok(start) = u8::try_from(at)
        {
            *slot = start;
            left += 1;
            at += 1 + usize::from(len);
        }
        Self { wire, starts, left }
    }
}

impl<'w> Iterator for RootFirst<'w> {
    type Item = &'w [u8];

    fn next(&mut self) -> Option<&'w [u8]> {
        self.left = self.left.checked_sub(1)?;
        let start = usize::from(*self.starts.get(self.left)?) + 1;
        let len = usize::from(*self.wire.get(start - 1)?);
        self.wire.get(start..start + len)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.left, Some(self.left))
    }
}

impl ExactSizeIterator for RootFirst<'_> {}

impl PartialOrd for Name<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Hash for Name<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        let mut buf = [0; MAX_NAME_LEN];
        let wire = self.to_wire(&mut buf);
        let mut lower = [0_u8; MAX_NAME_LEN];
        let lower = lower.get_mut(..wire.len()).unwrap_or_default();
        lower.copy_from_slice(wire);
        lower.make_ascii_lowercase();
        state.write(lower);
    }
}

/// Presentation form: labels joined by dots, ending in a dot; the special characters `.\"();@$` inside a label
/// are escaped with `\`, and bytes outside printable ASCII written `\DDD` (RFC 1035 §5.1).
impl fmt::Display for Name<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_root() {
            return f.write_str(".");
        }
        for label in self.labels() {
            text::write_escaped(f, label, 0x21..=0x7E, b".\\\"();@$")?;
            f.write_str(".")?;
        }
        Ok(())
    }
}

impl Name<'_> {
    /// Reads a name in presentation form (RFC 1035 §5.1): labels separated by dots, `\X` and `\DDD` escapes
    /// taken as label bytes; a name not ending in a dot is relative to `origin`, and `@` is `origin`.
    pub(crate) fn from_text(
        raw: &[u8],
        origin: Option<&Name<'_>>,
    ) -> Result<Name<'static>, TextErrorKind> {
        match raw {
            b"." => return Ok(Name::root()),
            b"@" => {
                return origin
                    .map(|o| o.clone().into_owned())
                    .ok_or(TextErrorKind::RelativeName);
            }
            _ => {}
        }
        // Built on the stack, then copied into one allocation of the exact size.
        let mut wire = Stack::default();
        // Offset of the length byte of the label being read.
        let mut label = 0;
        wire.push(0)?;
        let mut absolute = false;
        let mut i = 0;
        while let Some(&b) = raw.get(i) {
            i += 1;
            let byte = match b {
                b'.' => {
                    wire.close_label(label)?;
                    if i == raw.len() {
                        absolute = true;
                        break;
                    }
                    label = wire.len;
                    wire.push(0)?;
                    continue;
                }
                b'\\' => {
                    let (byte, used) = text::escape(raw.get(i..).unwrap_or_default())?;
                    i += used;
                    byte
                }
                // Names are never quoted; BIND refuses a bare quote too.
                b'"' => {
                    return Err(TextErrorKind::Invalid(
                        "domain name: a quote must be escaped",
                    ));
                }
                _ => b,
            };
            // Checked before the name length, so that a long label is reported as such.
            if wire.len - label > MAX_LABEL_LEN {
                return Err(TextErrorKind::Name(NameError::LabelTooLong));
            }
            wire.push(byte)?;
        }
        if absolute {
            wire.push(0)?;
        } else {
            wire.close_label(label)?;
            let origin = origin.ok_or(TextErrorKind::RelativeName)?;
            let mut buf = [0; MAX_NAME_LEN];
            wire.extend(origin.to_wire(&mut buf))?;
        }
        Ok(Name(Repr::Owned(wire.as_slice().into())))
    }
}

/// The wire form of a name being read from text: at most [`MAX_NAME_LEN`] bytes.
struct Stack {
    bytes: [u8; MAX_NAME_LEN],
    len: usize,
}

impl Default for Stack {
    fn default() -> Self {
        Self {
            bytes: [0; MAX_NAME_LEN],
            len: 0,
        }
    }
}

impl Stack {
    const TOO_LONG: TextErrorKind = TextErrorKind::Name(NameError::NameTooLong);

    fn push(&mut self, byte: u8) -> Result<(), TextErrorKind> {
        *self.bytes.get_mut(self.len).ok_or(Self::TOO_LONG)? = byte;
        self.len += 1;
        Ok(())
    }

    fn extend(&mut self, bytes: &[u8]) -> Result<(), TextErrorKind> {
        let end = self.len + bytes.len();
        self.bytes
            .get_mut(self.len..end)
            .ok_or(Self::TOO_LONG)?
            .copy_from_slice(bytes);
        self.len = end;
        Ok(())
    }

    fn as_slice(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or_default()
    }

    /// Sets the length byte at `at` for the label after it, which must be 1 to 63 bytes.
    fn close_label(&mut self, at: usize) -> Result<(), TextErrorKind> {
        let len = self.len - at - 1;
        if len == 0 {
            return Err(TextErrorKind::Name(NameError::EmptyLabel));
        }
        let len = u8::try_from(len)
            .ok()
            .filter(|&l| usize::from(l) <= MAX_LABEL_LEN)
            .ok_or(TextErrorKind::Name(NameError::LabelTooLong))?;
        if let Some(byte) = self.bytes.get_mut(at) {
            *byte = len;
        }
        Ok(())
    }
}

/// Reads a name in presentation form; one not ending in a dot is taken as absolute, `@` is the root.
impl FromStr for Name<'static> {
    type Err = TextError;

    fn from_str(s: &str) -> Result<Self, TextError> {
        Name::from_text(s.as_bytes(), Some(&Name::root())).map_err(|kind| TextError {
            line: 1,
            column: 1,
            kind,
        })
    }
}

impl fmt::Debug for Name<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Name({self})")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(labels: &[&[u8]]) -> Name<'static> {
        Name::from_labels(labels.iter().copied()).unwrap()
    }

    fn parse(text: &str) -> Name<'static> {
        text.parse().unwrap()
    }

    /// A reborrowed name is the name, over the same bytes, whatever its representation.
    #[test]
    fn reborrow_is_the_same_name() {
        let owned = parse("Www.Example.");
        let borrowed = owned.reborrow();
        assert_eq!(borrowed, owned);
        assert_eq!(borrowed.to_string(), "Www.Example.");
        let msg = [&[0; 12][..], b"\x03www\x07example\x00", &[0xC0, 16]].concat();
        let packed = Name::decode(&mut Reader::range(&msg, 12 + 13, msg.len())).unwrap();
        assert_eq!(packed.reborrow(), packed);
        assert_eq!(packed.reborrow().to_string(), "example.");
    }

    /// A shared name is the name, case kept, whatever it was made from, and its clones hold the same bytes.
    #[test]
    fn a_shared_name_is_the_name_and_its_clones_share_its_bytes() {
        let msg = [&[0; 12][..], b"\x03Www\x07Example\x00", &[0xC0, 16]].concat();
        let packed = Name::decode(&mut Reader::range(&msg, 12 + 13, msg.len())).unwrap();
        for name in [parse("Www.Example."), packed, Name::root()] {
            let shared = name.clone().into_shared();
            let mut buf = ([0; MAX_NAME_LEN], [0; MAX_NAME_LEN]);
            assert_eq!(shared.to_wire(&mut buf.0), name.to_wire(&mut buf.1));
            assert!(shared.same_wire(&name), "{name}");
            assert_eq!(shared.to_string(), name.to_string());
            assert_eq!(shared.wire_len(), name.wire_len());
            assert_eq!(shared.labels().count(), name.label_count());
            assert_eq!(shared.copy_wire(&mut buf.0), name.to_wire(&mut buf.1));
            assert_eq!(shared.reborrow(), name);
            assert_eq!(shared.clone().into_owned(), name);
            for clone in [shared.clone().into_shared(), shared.clone().into_owned()] {
                assert!(
                    core::ptr::eq(clone.flat().unwrap(), shared.flat().unwrap()),
                    "{name}"
                );
            }
        }
    }

    /// `sorted`, in canonical order, whose names `Name::cmp` and the byte order of `Name::key` both put as listed.
    fn assert_sorted(sorted: &[Name<'_>]) {
        for (i, a) in sorted.iter().enumerate() {
            for (j, b) in sorted.iter().enumerate() {
                assert_eq!(a.cmp(b), i.cmp(&j), "{a} against {b}");
                let mut keys = ([0; MAX_KEY_LEN], [0; MAX_KEY_LEN]);
                assert_eq!(
                    a.key(&mut keys.0).cmp(b.key(&mut keys.1)),
                    i.cmp(&j),
                    "{a} against {b}"
                );
            }
        }
    }

    /// RFC 4034 §6.1: the example order, whose labels all differ only past the first byte, in case or in depth.
    #[test]
    fn rfc4034_canonical_order() {
        assert_sorted(
            &[
                "example.",
                "a.example.",
                "yljkjljk.a.example.",
                "Z.a.example.",
                "zABC.a.EXAMPLE.",
                "z.example.",
                "\\001.z.example.",
                "*.z.example.",
                "\\200.z.example.",
            ]
            .map(parse),
        );
    }

    /// A label is ended by a byte below every other, and 0 and 1 are escaped, so that a label sorts before the
    /// longer ones it starts, and by itself, whatever follows it: Knot's `knot_dname_lf`, with no escape, orders
    /// `a\000.` before `x.a.`, which the root-first labels put after (`a` against `a\000`).
    #[test]
    fn a_label_sorts_before_the_longer_ones_it_starts() {
        assert_sorted(&["a.", "x.a.", "a\\000.", "a\\001.", "ab."].map(parse));
    }

    /// The most labels, 127 of one byte (255 bytes), where `a.` repeated is told from itself with one label
    /// changed to a byte below it, a byte of the escape, or a byte above it, in the leaf, the middle and the root
    /// label: keys and canonical order agree whichever label differs, both ways round.
    #[test]
    fn names_of_127_labels_order_as_their_labels() {
        let with = |at: usize, byte: u8| {
            let labels = (0..MAX_LABELS).map(|i| if i == at { byte } else { b'a' });
            let labels: Vec<_> = labels.map(|byte| [byte]).collect();
            Name::from_labels(labels.iter().map(<[u8; 1]>::as_slice)).expect("255 bytes")
        };
        let (leaf, middle, root) = (0, MAX_LABELS / 2, MAX_LABELS - 1);
        let sorted = [
            with(root, 0),
            with(root, 1),
            with(middle, 0),
            with(leaf, 0),
            with(leaf, b'a'),
            with(leaf, b'b'),
            with(middle, b'b'),
            with(root, b'b'),
        ];
        assert!(sorted.iter().all(|name| name.label_count() == MAX_LABELS));
        assert_sorted(&sorted);
    }

    #[test]
    fn the_root_sorts_first() {
        assert!(Name::root() < parse("a."));
        assert_eq!(Name::root().cmp(&Name::root()), Ordering::Equal);
        assert_eq!(Name::root().key(&mut [0; MAX_KEY_LEN]), b"");
    }

    #[test]
    fn keys_end_labels_and_escape_their_ends() {
        let mut buf = [0; MAX_KEY_LEN];
        assert_eq!(
            parse("Lake.Example.COM.").key(&mut buf),
            b"com\0example\0lake\0"
        );
        assert_eq!(
            parse("a\\000\\001\\002.").key(&mut buf),
            b"a\x01\x01\x01\x02\x02\0"
        );
        let longest = Name::from_labels(
            [[0; 63].as_slice(); 3]
                .into_iter()
                .chain([[0; 61].as_slice()]),
        );
        let longest = longest.expect("255 bytes");
        // The 250 bytes of its labels each escaped, and 4 label ends: within the bound.
        assert_eq!(longest.key(&mut buf).len(), 2 * 250 + 4);
    }

    #[test]
    fn deep_names_order_from_the_root() {
        let deep = parse("a.b.c.d.e.f.g.h.i.example.");
        let deeper = parse("b.b.c.d.e.f.g.h.i.example.");
        assert_eq!(deep.label_count(), 10);
        assert!(deep < deeper);
        assert!(parse("example.") < deep);
        assert!(deep < parse("z.example."));
        assert!(deep.ancestor(8) < deep);
        assert_eq!(deep.cmp(&deep.clone()), Ordering::Equal);
    }

    #[test]
    fn deep_names_share_labels_from_the_root() {
        let deep = parse("a.b.c.d.e.f.g.h.i.example.");
        let short = parse("x.i.EXAMPLE.");
        assert_eq!(deep.shared_labels(&short), 2);
        assert_eq!(short.shared_labels(&deep), 2);
        assert_eq!(deep.shared_labels(&deep.clone()), 10);
    }

    #[test]
    fn ancestors_parents_and_wildcards() {
        let n = parse("a.b.c.example.");
        assert_eq!(n.ancestor(2), parse("c.example."));
        assert_eq!(n.ancestor(9), n);
        assert!(n.ancestor(0).is_root());
        assert_eq!(n.parent(), Some(parse("b.c.example.")));
        assert_eq!(Name::root().parent(), None);
        assert_eq!(
            parse("c.example.").wildcard().unwrap(),
            parse("*.c.example.")
        );
        assert_eq!(n.shared_labels(&parse("x.C.example.")), 2);
    }

    #[test]
    fn a_wildcard_needs_room_for_its_label() {
        // 63 + 63 + 63 + 61 label bytes and their length bytes, and the root: the 255 bytes of the longest name.
        let long =
            Name::from_labels([&[b'a'; 63][..], &[b'a'; 63], &[b'a'; 63], &[b'a'; 61]]).unwrap();
        assert_eq!(long.wildcard(), Err(NameError::NameTooLong));
    }

    #[test]
    fn a_name_is_within_itself_and_its_ancestors_whatever_the_case() {
        let parse = |text: &str| text.parse::<Name<'static>>().unwrap();
        let www = parse("www.Example.com.");
        for zone in ["www.example.COM.", "example.com.", "com.", "."] {
            assert!(www.is_within(&parse(zone)), "{zone}");
        }
        for zone in [
            "ww.example.com.",
            "xample.com.",
            "org.",
            "a.www.example.com.",
        ] {
            assert!(!www.is_within(&parse(zone)), "{zone}");
        }
    }

    #[test]
    fn wire_form_ends_in_the_root_label() {
        let mut buf = [0; MAX_NAME_LEN];
        assert_eq!(
            name(&[b"a", b"bc"]).to_wire(&mut buf),
            [1, b'a', 2, b'b', b'c', 0]
        );
        assert_eq!(Name::root().to_wire(&mut buf), [0]);
    }

    /// A copy of the wire form is that form, whichever way the name is stored.
    #[test]
    fn the_copied_wire_form_is_the_wire_form() {
        // 12: "a" root; 15: "B" + pointer to 12.
        let msg = [&[0; 12][..], &[1, b'a', 0, 1, b'B', 0xC0, 12]].concat();
        let mut r = Reader::new(&msg);
        r.bytes(15).unwrap();
        let packed = Name::decode(&mut r).unwrap();
        for stored in [packed, name(&[b"a", b"bc"]), Name::root()] {
            let mut buf = [0xff; MAX_NAME_LEN];
            let expected = stored.to_wire(&mut [0; MAX_NAME_LEN]).to_vec();
            assert_eq!(stored.copy_wire(&mut buf), expected);
        }
    }

    #[test]
    fn labels_are_validated() {
        assert_eq!(Name::from_labels([&b""[..]]), Err(NameError::EmptyLabel));
        assert_eq!(
            Name::from_labels([&[b'a'; 64][..]]),
            Err(NameError::LabelTooLong)
        );
        assert!(Name::from_labels([&[b'a'; 63][..]]).is_ok());
    }

    #[test]
    fn label_count_leaves_out_the_root() {
        assert_eq!(Name::root().label_count(), 0);
        assert_eq!(name(&[b"b", b"a"]).label_count(), 2);
    }

    #[test]
    fn rfc4034_3_1_3_signed_label_count_leaves_out_a_leading_star() {
        assert_eq!(Name::root().signed_label_count(), 0);
        assert_eq!(name(&[b"*", b"a"]).signed_label_count(), 1);
        assert_eq!(name(&[b"b", b"*", b"a"]).signed_label_count(), 3);
    }

    #[test]
    fn uncompressed_names_refuse_pointers() {
        let msg = [&[0; 12][..], &[1, b'a', 0, 1, b'b', 0xC0, 12]].concat();
        let mut r = Reader::new(&msg);
        r.bytes(15).unwrap();
        let error = Name::decode_uncompressed(&mut r).unwrap_err();
        assert!(
            matches!(error.kind, DecodeErrorKind::Invalid(_)),
            "{error:?}"
        );
    }

    #[test]
    fn a_name_alone_reads_from_its_wire_form() {
        let name = Name::from_uncompressed(b"\x01a\x02bc\x00").unwrap();
        assert_eq!(name.to_string(), "a.bc.");
        assert_eq!(Name::from_uncompressed(b"\x00").unwrap(), Name::root());
        for wire in [
            &b""[..],
            b"\x01a",
            b"\x01a\x00\x00",
            b"\x01a\xC0\x00",
            b"\x40a",
        ] {
            assert!(Name::from_uncompressed(wire).is_err(), "{wire:?}");
        }
    }

    #[test]
    fn name_length_limit_is_255_with_the_root() {
        // 3 labels of 63 bytes = 192, plus one of 61 = 62 bytes of wire form: 254 + root = 255.
        let long = [b'a'; 63];
        let last = [b'a'; 61];
        assert!(Name::from_labels([&long[..], &long, &long, &last]).is_ok());
        let last = [b'a'; 62];
        assert_eq!(
            Name::from_labels([&long[..], &long, &long, &last]),
            Err(NameError::NameTooLong)
        );
    }

    #[test]
    fn display_escapes() {
        assert_eq!(
            name(&[b"www", b"example", b"com"]).to_string(),
            "www.example.com."
        );
        assert_eq!(
            name(&[b"a.b", b"\\", &[0x00, 0xff]]).to_string(),
            "a\\.b.\\\\.\\000\\255."
        );
        assert_eq!(Name::root().to_string(), ".");
    }

    #[test]
    fn decode_reads_one_name_and_stops() {
        let msg = [1, b'a', 0, 9];
        let mut r = Reader::new(&msg);
        assert_eq!(Name::decode(&mut r).unwrap(), name(&[b"a"]));
        assert_eq!(r.position(), 3);
    }

    #[test]
    fn decode_follows_a_pointer_and_resumes_after_it() {
        // 12: "a" root; 15: "b" + pointer to 12.
        let msg = [&[0; 12][..], &[1, b'a', 0, 1, b'b', 0xC0, 12, 7]].concat();
        let mut r = Reader::new(&msg);
        r.bytes(15).unwrap();
        assert_eq!(Name::decode(&mut r).unwrap(), name(&[b"b", b"a"]));
        assert_eq!(r.position(), 19);
    }

    #[test]
    fn a_decoded_name_borrows_and_matches_its_owned_copy() {
        use std::hash::BuildHasher;

        // 12: "a" root; 15: "B" + pointer to 12; 19: "b" "a" root, uncompressed.
        let msg = [
            &[0; 12][..],
            &[1, b'a', 0, 1, b'B', 0xC0, 12, 1, b'b', 1, b'a', 0],
        ]
        .concat();
        let mut r = Reader::new(&msg);
        r.bytes(15).unwrap();
        let packed = Name::decode(&mut r).unwrap();
        let flat = Name::decode(&mut r).unwrap();
        assert!(packed.is_packed() && !flat.is_packed());
        assert_eq!(
            packed.to_wire(&mut [0; MAX_NAME_LEN]),
            [1, b'B', 1, b'a', 0]
        );
        assert_eq!(packed.wire_len(), 5);
        assert_eq!(packed.labels().collect::<Vec<_>>(), [b"B", b"a"]);
        assert_eq!(packed, flat);
        let hasher = std::hash::RandomState::new();
        assert_eq!(hasher.hash_one(&packed), hasher.hash_one(&flat));
        let owned = packed.clone().into_owned();
        assert_eq!(owned, packed);
        assert_eq!(owned.to_string(), "B.a.");
        assert_ne!(packed, name(&[b"b"]));
    }

    #[test]
    fn decode_rejects_pointers_that_do_not_go_back() {
        // A pointer to itself, to later bytes, to a label that points back at it, and into the header.
        for name in [
            &[0xC0, 12][..],
            &[0xC0, 14, 0],
            &[1, b'a', 0xC0, 12],
            &[0xC0, 1],
        ] {
            let msg = [&[0; 12][..], name].concat();
            let mut r = Reader::new(&msg);
            r.bytes(12).unwrap();
            let err = Name::decode(&mut r).unwrap_err();
            assert_eq!(err.kind, DecodeErrorKind::BadPointer, "{msg:?}");
        }
    }

    #[test]
    fn decode_rejects_a_prior_name_running_over_its_pointer() {
        // 12: a 3-byte label holding the name at 13, a pointer back to 12, then "x" and the root.
        let msg = [&[0; 12][..], &[3, 0xC0, 12, b'x', 0]].concat();
        let mut r = Reader::new(&msg);
        r.bytes(13).unwrap();
        let err = Name::decode(&mut r).unwrap_err();
        assert_eq!(err.kind, DecodeErrorKind::BadPointer);
    }

    #[test]
    fn decode_rejects_reserved_label_types_and_truncation() {
        for (msg, kind) in [
            (&[0x40, 0][..], DecodeErrorKind::ReservedLabelType),
            (&[0x7F, 0], DecodeErrorKind::ReservedLabelType),
            (&[0x80, 0], DecodeErrorKind::ReservedLabelType),
            (&[0xBF, 0], DecodeErrorKind::ReservedLabelType),
            (&[3, b'a', b'b'], DecodeErrorKind::UnexpectedEnd),
            (&[1, b'a'], DecodeErrorKind::UnexpectedEnd),
            (&[0xC0], DecodeErrorKind::UnexpectedEnd),
        ] {
            let err = Name::decode(&mut Reader::new(msg)).unwrap_err();
            assert_eq!(err.kind, kind, "{msg:?}");
        }
    }

    #[test]
    fn decode_rejects_expanded_names_over_255_bytes() {
        // Each name is a 63-byte label pointing at the one before: 5 of them expand to 320 bytes.
        let mut msg = vec![0];
        let mut last = 0;
        for _ in 0..5 {
            let at = msg.len();
            msg.push(63);
            msg.extend_from_slice(&[b'a'; 63]);
            let [hi, lo] = u16::try_from(last).unwrap().to_be_bytes();
            msg.extend_from_slice(&[0xC0 | hi, lo]);
            last = at;
        }
        let mut r = Reader::new(&msg);
        r.bytes(last).unwrap();
        assert_eq!(
            Name::decode(&mut r).unwrap_err().kind,
            DecodeErrorKind::NameTooLong
        );
    }

    /// RFC 1035 §4.1.4 figure: F.ISI.ARPA at 20, FOO.F.ISI.ARPA at 40, ARPA at 64, the root at 92.
    #[test]
    fn s4_1_4_figure_decodes_at_each_offset() {
        let mut msg = vec![0; 20];
        msg.extend_from_slice(&[1, b'F', 3, b'I', b'S', b'I', 4, b'A', b'R', b'P', b'A', 0]);
        msg.resize(40, 0);
        msg.extend_from_slice(&[3, b'F', b'O', b'O', 0xC0, 20]);
        msg.resize(64, 0);
        msg.extend_from_slice(&[0xC0, 26]);
        msg.resize(93, 0);
        let at = |offset: usize| {
            let mut r = Reader::new(&msg);
            r.bytes(offset).unwrap();
            let decoded = Name::decode(&mut r).unwrap();
            (decoded, r.position())
        };
        assert_eq!(at(20), (name(&[b"F", b"ISI", b"ARPA"]), 32));
        assert_eq!(at(40), (name(&[b"FOO", b"F", b"ISI", b"ARPA"]), 46));
        assert_eq!(at(64), (name(&[b"ARPA"]), 66));
        assert_eq!(at(92), (Name::root(), 93));
    }

    #[test]
    fn s4_1_4_pointers_use_the_low_14_bits() {
        // The name sits at 0x0102 (258): the pointer is 0xC1 0x02.
        let mut msg = vec![0; 0x0102];
        msg.extend_from_slice(&[1, b'a', 0]);
        msg.extend_from_slice(&[0xC1, 0x02]);
        let mut r = Reader::new(&msg);
        r.bytes(0x0105).unwrap();
        let decoded = Name::decode(&mut r).unwrap();
        assert_eq!(decoded, name(&[b"a"]));
        assert_eq!(decoded.to_wire(&mut [0; MAX_NAME_LEN]), [1, b'a', 0]);
    }

    #[test]
    fn s4_1_4_a_name_may_be_only_a_pointer_or_labels_then_a_pointer() {
        // After the header, "b" root at 12, then "a" + pointer to 12 and a bare pointer.
        let msg = [&[0; 12][..], &[1, b'b', 0, 1, b'a', 0xC0, 12, 0xC0, 12]].concat();
        let mut r = Reader::new(&msg);
        r.bytes(15).unwrap();
        assert_eq!(Name::decode(&mut r).unwrap(), name(&[b"a", b"b"]));
        assert_eq!(Name::decode(&mut r).unwrap(), name(&[b"b"]));
        assert!(r.is_empty());
    }

    /// A buffer larger than a DNS message: a compressed name past offset 65535 still decodes.
    #[test]
    fn s4_1_4_a_compressed_name_past_65535_bytes_decodes() {
        let mut buf = vec![0; 12];
        buf.extend_from_slice(&[1, b'b', 0]);
        buf.resize(70_000, 0);
        buf.extend_from_slice(&[1, b'a', 0xC0, 12]);
        let mut r = Reader::new(&buf);
        r.bytes(70_000).unwrap();
        let decoded = Name::decode(&mut r).unwrap();
        assert!(r.is_empty());
        assert_eq!(decoded, name(&[b"a", b"b"]));
        assert_eq!(decoded.to_string(), "a.b.");
    }

    #[test]
    fn s4_1_4_long_pointer_chains_are_rejected() {
        // After the header, the root at 12, then pointers each to the one before: a chain of `hops` pointers
        // ends at the root.
        let chain = |hops: u16| {
            let mut msg = vec![0; 12];
            msg.extend_from_slice(&[0, 0xC0, 12]);
            for target in (1..hops).map(|i| 13 + 2 * (i - 1)) {
                msg.extend_from_slice(&(0xC000 | target).to_be_bytes());
            }
            let start = msg.len() - 2;
            let mut r = Reader::new(&msg);
            r.bytes(start).unwrap();
            Name::decode(&mut r).map(Name::into_owned)
        };
        assert_eq!(chain(127).unwrap(), Name::root());
        assert_eq!(chain(128).unwrap_err().kind, DecodeErrorKind::BadPointer);
    }

    /// RFC 1035 §2.3.4.
    #[test]
    fn s2_3_4_label_and_name_limits_on_the_wire() {
        assert_eq!(MAX_LABEL_LEN, 63);
        assert_eq!(MAX_NAME_LEN, 255);
        // A 63-byte label decodes; a length byte of 64 is a reserved label type (0b01......).
        let mut wire = vec![63];
        wire.extend_from_slice(&[b'x'; 63]);
        wire.push(0);
        assert!(Name::decode(&mut Reader::new(&wire)).is_ok());
        wire[0] = 64;
        assert!(Name::decode(&mut Reader::new(&wire)).is_err());
        // 255 bytes of wire form decode; 256 do not.
        let labels = |last: u8| {
            let mut wire = Vec::new();
            for _ in 0..3 {
                wire.push(63);
                wire.extend_from_slice(&[b'x'; 63]);
            }
            wire.push(last);
            wire.extend_from_slice(&vec![b'x'; usize::from(last)]);
            wire.push(0);
            wire
        };
        assert!(Name::decode(&mut Reader::new(&labels(61))).is_ok());
        let err = Name::decode(&mut Reader::new(&labels(62))).unwrap_err();
        assert_eq!(err.kind, DecodeErrorKind::NameTooLong);
    }

    #[test]
    fn a_sub_reader_cannot_read_inline_labels_past_its_end() {
        let msg = [1, b'a', 0];
        let mut r = Reader::new(&msg);
        let mut sub = r.sub(2).unwrap();
        assert_eq!(
            Name::decode(&mut sub).unwrap_err().kind,
            DecodeErrorKind::UnexpectedEnd
        );
    }

    /// A reader ends where its input does, whatever the message holds past it: a reserved label type, or the second
    /// byte of a pointer to a valid name.
    #[test]
    fn a_sub_reader_cannot_read_a_label_type_or_a_pointer_past_its_end() {
        // After the header, the root at 12, a pointer to it at 13, a reserved label type at 15.
        let msg = [&[0; 12][..], &[0, 0xC0, 12, 0x40]].concat();
        for (start, end) in [(13, 14), (15, 15)] {
            assert_eq!(
                Name::decode(&mut Reader::range(&msg, start, end))
                    .unwrap_err()
                    .kind,
                DecodeErrorKind::UnexpectedEnd
            );
        }
    }
}
