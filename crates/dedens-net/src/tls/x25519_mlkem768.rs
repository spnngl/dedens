//! X25519MLKEM768, the hybrid key exchange of draft-ietf-tls-ecdhe-mlkem-05 (§4, codepoint 0x11EC in §7.1), TLS 1.3
//! only: ML-KEM-768 (FIPS 203) from the `RustCrypto` `ml-kem` crate, X25519 rustls' own ring group, combined as
//! rustls combines them for aws-lc-rs (D238).

use compio::rustls::crypto::ring::kx_group::X25519;
use compio::rustls::crypto::{
    ActiveKeyExchange, CompletedKeyExchange, SecureRandom as _, SharedSecret, SupportedKxGroup,
};
use compio::rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};
use ml_kem::ml_kem_768::{Ciphertext, DecapsulationKey, EncapsulationKey};
use ml_kem::{B32, Decapsulate as _, Key, KeyExport as _, KeyInit as _, Seed};
use zeroize::Zeroizing;

use super::Random;

/// Length of the X25519 part of either share (§4.1, §4.2).
const X25519_LEN: usize = 32;

/// Length of the ML-KEM-768 encapsulation key, the first part of the client's share (§4.1).
pub(crate) const ENCAPSULATION_KEY_LEN: usize = 1184;

/// Length of the ML-KEM-768 ciphertext, the first part of the server's share (§4.2).
pub(crate) const CIPHERTEXT_LEN: usize = 1088;

/// The group as rustls offers and negotiates it.
pub static X25519MLKEM768: &dyn SupportedKxGroup = &X25519MlKem768;

/// X25519MLKEM768: the client's share the encapsulation key then its X25519 key (§4.1), the server's share the
/// ciphertext then its X25519 key (§4.2), the secret ML-KEM's then X25519's (§4.3).
#[derive(Debug)]
struct X25519MlKem768;

impl SupportedKxGroup for X25519MlKem768 {
    /// The client's half: an X25519 key and an ML-KEM-768 key, fresh. Our copy of the seed is wiped once used and
    /// the key when dropped; the copies `ml-kem` makes on the stack while it derives the key (it takes the seed by
    /// value) are not, which Rust gives no way to do.
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let classical = X25519.start()?;
        let mut seed = Zeroizing::new(Seed::default());
        Random.fill(seed.as_mut_slice())?;
        let decapsulation = Box::new(DecapsulationKey::new(&seed));
        let share = [
            decapsulation.encapsulation_key().to_bytes().as_slice(),
            classical.pub_key(),
        ]
        .concat();
        Ok(Box::new(Active {
            classical,
            decapsulation,
            share,
        }))
    }

    /// The server's half: the client's encapsulation key checked as FIPS 203 §7.2 says and a secret encapsulated
    /// to it, the X25519 exchange with the client's key.
    ///
    /// # Errors
    ///
    /// [`PeerMisbehaved::InvalidKeyShare`] for a share of another length or an encapsulation key that fails the
    /// check (§4.2), and as rustls' X25519 for its part (an all-zero secret, §4.3).
    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let (encapsulation_key, classical_share) = split(client_share, ENCAPSULATION_KEY_LEN)?;
        let encapsulation_key = Key::<EncapsulationKey>::try_from(encapsulation_key)
            .ok()
            .and_then(|key| EncapsulationKey::new(&key).ok())
            .ok_or(INVALID_KEY_SHARE)?;
        let classical = X25519.start_and_complete(classical_share)?;
        let mut randomness = Zeroizing::new(B32::default());
        Random.fill(randomness.as_mut_slice())?;
        let (ciphertext, secret) = encapsulation_key.encapsulate_deterministic(&randomness);
        let secret = Zeroizing::new(secret);
        Ok(CompletedKeyExchange {
            group: NamedGroup::X25519MLKEM768,
            pub_key: [ciphertext.as_slice(), &classical.pub_key].concat(),
            secret: SharedSecret::from(
                [secret.as_slice(), classical.secret.secret_bytes()].concat(),
            ),
        })
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    /// TLS 1.3 alone: the draft defines no other.
    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

/// The client's half under way: its keys, the decapsulation key wiped when dropped (the crate's `Drop`), but for
/// the stack copies of [`X25519MlKem768::start`].
struct Active {
    classical: Box<dyn ActiveKeyExchange>,
    decapsulation: Box<DecapsulationKey>,
    share: Vec<u8>,
}

impl ActiveKeyExchange for Active {
    /// The secret of the server's share.
    ///
    /// # Errors
    ///
    /// [`PeerMisbehaved::InvalidKeyShare`] for a share of another length (§4.2), and as rustls' X25519 for its
    /// part. A ciphertext altered in transit is no error here: ML-KEM rejects implicitly with an unrelated
    /// secret (FIPS 203 §6.3), and the handshake fails at the server's Finished.
    fn complete(self: Box<Self>, server_share: &[u8]) -> Result<SharedSecret, Error> {
        let (ciphertext, classical_share) = split(server_share, CIPHERTEXT_LEN)?;
        // Cannot fail once `split` checked the length; kept as a check rather than a panic.
        let ciphertext = Ciphertext::try_from(ciphertext).map_err(|_| INVALID_KEY_SHARE)?;
        let classical = self.classical.complete(classical_share)?;
        let secret = Zeroizing::new(self.decapsulation.decapsulate(&ciphertext));
        Ok(SharedSecret::from(
            [secret.as_slice(), classical.secret_bytes()].concat(),
        ))
    }

    /// The X25519 key alone, which rustls also offers as a share of X25519, the one a server not taking the
    /// hybrid may pick: one key for both.
    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((self.classical.group(), self.classical.pub_key()))
    }

    fn complete_hybrid_component(
        self: Box<Self>,
        server_share: &[u8],
    ) -> Result<SharedSecret, Error> {
        self.classical.complete(server_share)
    }

    fn pub_key(&self) -> &[u8] {
        &self.share
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

/// What rustls answers for a share it cannot use: an `illegal_parameter` alert.
const INVALID_KEY_SHARE: Error = Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);

/// The ML-KEM part of `share`, `mlkem_len` bytes, and the X25519 part after it.
fn split(share: &[u8], mlkem_len: usize) -> Result<(&[u8], &[u8]), Error> {
    if share.len() == mlkem_len + X25519_LEN {
        Ok(share.split_at(mlkem_len))
    } else {
        Err(INVALID_KEY_SHARE)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The client's share, its active half, and the server's completed half for it.
    fn exchange() -> (Box<dyn ActiveKeyExchange>, CompletedKeyExchange) {
        let client = X25519MLKEM768.start().expect("a client half");
        let server = X25519MLKEM768
            .start_and_complete(client.pub_key())
            .expect("a server half");
        (client, server)
    }

    #[test]
    fn both_sides_get_the_same_64_byte_secret() {
        let (client, server) = exchange();
        assert_eq!(client.pub_key().len(), ENCAPSULATION_KEY_LEN + X25519_LEN);
        assert_eq!(server.pub_key.len(), CIPHERTEXT_LEN + X25519_LEN);
        assert_eq!(server.group, NamedGroup::X25519MLKEM768);
        let secret = client.complete(&server.pub_key).expect("a secret");
        assert_eq!(secret.secret_bytes().len(), 64);
        assert_eq!(secret.secret_bytes(), server.secret.secret_bytes());
    }

    /// The shares of `just tls-capture` of `side`, by OpenSSL to Cloudflare and Google and theirs back.
    fn captured(side: &str) -> Vec<Vec<u8>> {
        let files = ["default", "hybrid"].into_iter().flat_map(|kind| {
            ["cloudflare", "google"]
                .map(|server| format!("tls/openssl-{kind}-{server}.{side}_share.11ec"))
        });
        files
            .map(|file| std::fs::read(dedens_testkit::path(&file)).expect("a capture"))
            .collect()
    }

    /// OpenSSL's shares pass the check of the encapsulation key, which bytes in another order would fail at
    /// about 768 coefficients (FIPS 203 §7.2): the layout of §4.1 is OpenSSL's.
    #[test]
    fn captured_client_shares_are_taken() {
        for share in captured("client") {
            let server = X25519MLKEM768
                .start_and_complete(&share)
                .expect("a server half");
            assert_eq!(server.pub_key.len(), CIPHERTEXT_LEN + X25519_LEN);
        }
    }

    /// Cloudflare's and Google's shares are read: of the right length, a secret of 64 bytes comes out (it is not
    /// checked: the shares answered OpenSSL's keys, and implicit rejection completes any 1120-byte ciphertext).
    #[test]
    fn captured_server_shares_are_read() {
        for share in captured("server") {
            let client = X25519MLKEM768.start().expect("a client half");
            let secret = client.complete(&share).expect("a secret");
            assert_eq!(secret.secret_bytes().len(), 64);
        }
    }

    /// The lengths of §4.1 and §4.2 are the crate's.
    #[test]
    fn the_lengths_are_ml_kem_768s() {
        let key = DecapsulationKey::new(&Seed::default());
        let (ciphertext, _) = key
            .encapsulation_key()
            .encapsulate_deterministic(&B32::default());
        assert_eq!(
            key.encapsulation_key().to_bytes().len(),
            ENCAPSULATION_KEY_LEN
        );
        assert_eq!(ciphertext.len(), CIPHERTEXT_LEN);
    }

    /// The secret is ML-KEM's then X25519's (§4.3): its last half is the X25519 exchange of the same keys.
    #[test]
    fn the_secret_ends_with_x25519s() {
        let (client, server) = exchange();
        let x25519_server = &server.pub_key[CIPHERTEXT_LEN..];
        let x25519 = client
            .complete_hybrid_component(x25519_server)
            .expect("the X25519 secret");
        assert_eq!(&server.secret.secret_bytes()[32..], x25519.secret_bytes());
    }

    /// The X25519 key of the hybrid share is the one rustls offers as the X25519 share.
    #[test]
    fn the_x25519_component_is_the_shares_end() {
        let client = X25519MLKEM768.start().expect("a client half");
        let (group, key) = client.hybrid_component().expect("a component");
        assert_eq!(group, NamedGroup::X25519);
        assert_eq!(key, &client.pub_key()[ENCAPSULATION_KEY_LEN..]);
    }

    #[test]
    fn shares_of_other_lengths_are_refused() {
        let client = X25519MLKEM768.start().expect("a client half");
        let share = client.pub_key();
        let longer = [share, &[0]].concat();
        for wrong in [&share[1..], longer.as_slice(), &[]] {
            assert_eq!(
                X25519MLKEM768.start_and_complete(wrong).err(),
                Some(INVALID_KEY_SHARE)
            );
        }
        let server = X25519MLKEM768
            .start_and_complete(share)
            .expect("a server half");
        let longer = [server.pub_key.as_slice(), &[0]].concat();
        for wrong in [&server.pub_key[1..], longer.as_slice()] {
            let client = X25519MLKEM768.start().expect("a client half");
            assert_eq!(client.complete(wrong).err(), Some(INVALID_KEY_SHARE));
        }
    }

    /// An encapsulation key whose coefficients are not reduced modulo q fails FIPS 203 §7.2's check (§4.2).
    #[test]
    fn an_unreduced_encapsulation_key_is_refused() {
        let client = X25519MLKEM768.start().expect("a client half");
        let mut share = client.pub_key().to_vec();
        share[..2].copy_from_slice(&[0xff, 0xff]);
        assert_eq!(
            X25519MLKEM768.start_and_complete(&share).err(),
            Some(INVALID_KEY_SHARE)
        );
    }

    /// An all-zero X25519 key gives an all-zero secret, refused (§4.3, RFC 8446 §7.4.2).
    #[test]
    fn an_all_zero_x25519_key_is_refused() {
        let client = X25519MLKEM768.start().expect("a client half");
        let mut share = client.pub_key().to_vec();
        share[ENCAPSULATION_KEY_LEN..].fill(0);
        assert_eq!(
            X25519MLKEM768.start_and_complete(&share).err(),
            Some(INVALID_KEY_SHARE)
        );
        let server = X25519MLKEM768
            .start_and_complete(client.pub_key())
            .expect("a server half");
        let mut reply = server.pub_key;
        reply[CIPHERTEXT_LEN..].fill(0);
        assert_eq!(client.complete(&reply).err(), Some(INVALID_KEY_SHARE));
    }

    /// A ciphertext altered in transit decapsulates to an unrelated secret, without an error (FIPS 203 §6.3).
    #[test]
    fn a_tampered_ciphertext_gives_another_secret() {
        let (client, server) = exchange();
        let mut reply = server.pub_key;
        reply[0] ^= 1;
        let secret = client.complete(&reply).expect("a secret");
        assert_ne!(
            secret.secret_bytes()[..32],
            server.secret.secret_bytes()[..32]
        );
        assert_eq!(
            secret.secret_bytes()[32..],
            server.secret.secret_bytes()[32..]
        );
    }

    #[test]
    fn tls_1_3_alone() {
        assert!(X25519MLKEM768.usable_for_version(ProtocolVersion::TLSv1_3));
        assert!(!X25519MLKEM768.usable_for_version(ProtocolVersion::TLSv1_2));
    }
}
