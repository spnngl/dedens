//! The random bytes of one encryption, drawn before it so that no randomness fails inside it (D79, D98), or of one
//! step of a recursive resolution, which draws its server with them (D195).

use core::convert::Infallible;
use std::io;

use rand_core::{TryCryptoRng, TryRng};
use zeroize::Zeroizing;

use crate::io::Io;

/// The bytes one encryption draws: for Oblivious `DoH`, the ephemeral key of a query and the nonce of a response, 32 and 16
/// (RFC 9180 §7.1.3, RFC 9230 §6.2); for `DNSCrypt`, a nonce and a byte of padding, 12 and 1, and a client key, 32, or
/// an X-Wing encapsulation, 64 (D101); with room to spare.
pub(crate) const ENTROPY: usize = 96;

/// Random bytes for one encryption (Oblivious `DoH`: `dedens_odoh::encrypt_query` and `encrypt_response`; `DNSCrypt`: a
/// query), drawn when made, so that a failing generator is an error where the exchange starts and not a panic where the encryption
/// draws. One per encryption: a second would reuse the bytes.
///
/// A draw past the bytes, which no encryption makes, gets zeros and is no panic: [`Entropy::finish`] says so, and
/// what was encrypted is then dropped.
pub struct Entropy {
    bytes: Zeroizing<[u8; ENTROPY]>,
    pub(crate) used: usize,
    /// A draw found too few bytes left.
    exhausted: bool,
}

impl Entropy {
    /// Draws the bytes.
    ///
    /// # Errors
    ///
    /// [`getrandom::Error`] when the system has none.
    pub fn new() -> Result<Self, getrandom::Error> {
        let mut bytes = Zeroizing::new([0; ENTROPY]);
        getrandom::fill(bytes.as_mut_slice())?;
        Ok(Self {
            bytes,
            used: 0,
            exhausted: false,
        })
    }

    /// Draws the bytes from `io`, the seam of randomness that tests replace.
    ///
    /// # Errors
    ///
    /// [`io::Error`] when `io` has none to give.
    pub fn from_io(io: &impl Io) -> io::Result<Self> {
        let mut bytes = Zeroizing::new([0; ENTROPY]);
        io.random(bytes.as_mut_slice())?;
        Ok(Self {
            bytes,
            used: 0,
            exhausted: false,
        })
    }

    /// Whether every draw got random bytes: to be asked once the encryption is done, before its output is used.
    ///
    /// # Errors
    ///
    /// [`getrandom::Error::UNEXPECTED`] when a draw found too few bytes left.
    pub fn finish(self) -> Result<(), getrandom::Error> {
        if self.exhausted {
            Err(getrandom::Error::UNEXPECTED)
        } else {
            Ok(())
        }
    }

    /// Fills `dst` with the next bytes, or with zeros when there are too few.
    fn fill(&mut self, dst: &mut [u8]) {
        let taken = self
            .used
            .checked_add(dst.len())
            .and_then(|end| Some((self.bytes.get(self.used..end)?, end)));
        if let Some((bytes, end)) = taken {
            dst.copy_from_slice(bytes);
            self.used = end;
        } else {
            dst.fill(0);
            self.exhausted = true;
        }
    }
}

/// The bytes [`EntropyPool`] draws at once: sixteen [`Entropy`]s.
const POOL: usize = 16 * ENTROPY;

/// Random bytes from [`Io::random`], drawn sixteen [`Entropy`]s at a time and handed out as such, each byte once: one
/// system call per sixteen, for a recursive resolution, which takes one at each of its steps (D201).
pub struct EntropyPool {
    bytes: Zeroizing<[u8; POOL]>,
    used: usize,
}

impl EntropyPool {
    /// None drawn yet.
    #[must_use]
    pub fn new() -> Self {
        Self {
            bytes: Zeroizing::new([0; POOL]),
            used: POOL,
        }
    }

    /// The next [`Entropy`], the pool drawn again from `io` when it holds too few bytes; those handed out are wiped.
    ///
    /// # Errors
    ///
    /// [`io::Error`] when `io` has none to give.
    pub fn entropy(&mut self, io: &impl Io) -> io::Result<Entropy> {
        if self.used + ENTROPY > POOL {
            io.random(self.bytes.as_mut_slice())?;
            self.used = 0;
        }
        let taken = &mut self.bytes[self.used..self.used + ENTROPY];
        let mut bytes = Zeroizing::new([0; ENTROPY]);
        bytes.copy_from_slice(taken);
        taken.fill(0);
        self.used += ENTROPY;
        Ok(Entropy {
            bytes,
            used: 0,
            exhausted: false,
        })
    }
}

impl Default for EntropyPool {
    fn default() -> Self {
        Self::new()
    }
}

impl TryRng for Entropy {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut bytes = [0; 4];
        self.fill(&mut bytes);
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut bytes = [0; 8];
        self.fill(&mut bytes);
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        self.fill(dst);
        Ok(())
    }
}

impl TryCryptoRng for Entropy {}

#[cfg(test)]
mod tests {
    use rand_core::TryRng;

    use super::*;

    /// A draw takes the next bytes in order, as the 32-bit and the 64-bit integers `rand_core` asks for.
    #[test]
    fn integers_are_the_next_bytes_in_order() {
        let mut entropy = Entropy::new().expect("randomness");
        let bytes = entropy.bytes.to_vec();
        let (Ok(first), Ok(second)) = (entropy.try_next_u32(), entropy.try_next_u64());
        assert_eq!(first.to_le_bytes(), bytes[..4]);
        assert_eq!(second.to_le_bytes(), bytes[4..12]);
        assert_eq!(entropy.used, 12);
        assert!(entropy.finish().is_ok());
    }

    /// The pool hands out its bytes in order, each once, wiped behind it, and draws again when it holds too few.
    #[test]
    fn the_pool_hands_out_each_byte_once() {
        let mut pool = EntropyPool::new();
        let io = crate::io::Compio;
        let first = pool.entropy(&io).expect("randomness");
        let drawn = *pool.bytes;
        assert_ne!(*first.bytes, [0; ENTROPY]);
        assert_eq!(drawn[..ENTROPY], [0; ENTROPY]);
        for i in 1..POOL / ENTROPY {
            let next = pool.entropy(&io).expect("randomness");
            assert_eq!(*next.bytes, drawn[i * ENTROPY..(i + 1) * ENTROPY]);
        }
        assert!(pool.bytes.iter().all(|&b| b == 0));
        let again = pool.entropy(&io).expect("randomness");
        assert_eq!(pool.used, ENTROPY);
        assert_ne!(*again.bytes, drawn[..ENTROPY]);
    }
}
