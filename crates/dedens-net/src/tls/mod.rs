//! TLS for DNS over TLS (RFC 7858) and over QUIC (RFC 9250): which certificates a client trusts and the client
//! configurations built from that; the certificate a server presents and the server configurations.
//!
//! The strict privacy profile of RFC 8310 §6.6: a server whose certificate does not verify for the name expected,
//! or the address when there is none, is not queried, short of [`Trust::Anyone`]. rustls with ring, TLS 1.2 and
//! 1.3 (RFC 8310 §9: no older version) over TCP, TLS 1.3 alone over QUIC (RFC 9001 §4.2), session resumption on
//! (RFC 7858 §3.4), ALPN `dot`, `doq` or `h3` (RFC 9461 §4.1, RFC 9250 §4.1.1, RFC 9114 §3.1), the post-quantum
//! hybrid key exchange X25519MLKEM768 first for a client, for a server when the client lists no X25519
//! (draft-ietf-tls-ecdhe-mlkem-05, D238).

mod choice;
mod x25519_mlkem768;

use std::sync::{Arc, LazyLock, PoisonError, RwLock};

pub use choice::{Acceptor, Exchange, HelloReader};
use choice::{Pair, QuicServer};
use compio::quic::ServerConfig;
use compio::quic::crypto::rustls::QuicServerConfig;
use compio::rustls;
use compio::rustls::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use compio::rustls::crypto::ring::{self, kx_group};
use compio::rustls::crypto::{
    CryptoProvider, GetRandomFailed, KeyProvider, SecureRandom, SupportedKxGroup,
    WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature,
};
use compio::rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use compio::rustls::server::{ClientHello, ResolvesServerCert};
use compio::rustls::sign::{CertifiedKey, SigningKey};
use compio::rustls::version::TLS13;
use compio::rustls::{
    ClientConfig, DEFAULT_VERSIONS, DigitallySignedStruct, Error, RootCertStore, SignatureScheme,
    SupportedProtocolVersion,
};
use compio::tls::TlsConnector;
use webpki::ring as webpki_ring;
pub use x25519_mlkem768::X25519MLKEM768;
use zeroize::Zeroizing;

/// Which server certificates a client accepts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum Trust {
    /// Those the operating system's trust store verifies.
    #[default]
    System,
    /// Those signed by one of these certificate authorities, instead of the system's.
    Roots(Vec<CertificateDer<'static>>),
    /// Any, unverified: for tests only, the connection is encrypted but the server unknown.
    Anyone,
}

/// The crypto provider of every TLS client of the tree, the downloads of `ureq` included, and of a server's hybrid
/// configuration (D60, D238): rustls' ring provider, which rustls deprecates for lack of post-quantum key exchange,
/// rebuilt from its public parts, with the key exchange groups [`X25519MLKEM768`], X25519, P-256.
///
/// A client sends a share of the hybrid and one of X25519, the same X25519 key in both. A server takes the groups'
/// order from the client alone (see [`Exchange`]).
#[must_use]
pub fn provider() -> Arc<CryptoProvider> {
    Arc::clone(&PROVIDER)
}

/// [`provider`], built once.
static PROVIDER: LazyLock<Arc<CryptoProvider>> =
    LazyLock::new(|| ring_with(vec![X25519MLKEM768, kx_group::X25519, kx_group::SECP256R1]));

/// The provider of a server's classical configuration: [`provider`] without the hybrid.
static CLASSICAL: LazyLock<Arc<CryptoProvider>> =
    LazyLock::new(|| ring_with(vec![kx_group::X25519, kx_group::SECP256R1]));

/// rustls' ring provider with the key exchange `groups`.
fn ring_with(groups: Vec<&'static dyn SupportedKxGroup>) -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        cipher_suites: ring::DEFAULT_CIPHER_SUITES.to_vec(),
        kx_groups: groups,
        signature_verification_algorithms: SIGNATURE_ALGORITHMS,
        secure_random: &Random,
        key_provider: &Keys,
    })
}

/// The signatures a peer's certificate and handshake may carry: those of rustls' ring provider, which keeps its
/// list private, from rustls-webpki's ring algorithms as rustls takes them.
const SIGNATURE_ALGORITHMS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[
        webpki_ring::ECDSA_P256_SHA256,
        webpki_ring::ECDSA_P256_SHA384,
        webpki_ring::ECDSA_P384_SHA256,
        webpki_ring::ECDSA_P384_SHA384,
        webpki_ring::ED25519,
        webpki_ring::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
        webpki_ring::RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
        webpki_ring::RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
        webpki_ring::RSA_PKCS1_2048_8192_SHA256,
        webpki_ring::RSA_PKCS1_2048_8192_SHA384,
        webpki_ring::RSA_PKCS1_2048_8192_SHA512,
        webpki_ring::RSA_PKCS1_2048_8192_SHA256_ABSENT_PARAMS,
        webpki_ring::RSA_PKCS1_2048_8192_SHA384_ABSENT_PARAMS,
        webpki_ring::RSA_PKCS1_2048_8192_SHA512_ABSENT_PARAMS,
    ],
    mapping: &[
        (
            SignatureScheme::ECDSA_NISTP384_SHA384,
            &[
                webpki_ring::ECDSA_P384_SHA384,
                webpki_ring::ECDSA_P256_SHA384,
            ],
        ),
        (
            SignatureScheme::ECDSA_NISTP256_SHA256,
            &[
                webpki_ring::ECDSA_P256_SHA256,
                webpki_ring::ECDSA_P384_SHA256,
            ],
        ),
        (SignatureScheme::ED25519, &[webpki_ring::ED25519]),
        (
            SignatureScheme::RSA_PSS_SHA512,
            &[webpki_ring::RSA_PSS_2048_8192_SHA512_LEGACY_KEY],
        ),
        (
            SignatureScheme::RSA_PSS_SHA384,
            &[webpki_ring::RSA_PSS_2048_8192_SHA384_LEGACY_KEY],
        ),
        (
            SignatureScheme::RSA_PSS_SHA256,
            &[webpki_ring::RSA_PSS_2048_8192_SHA256_LEGACY_KEY],
        ),
        (
            SignatureScheme::RSA_PKCS1_SHA512,
            &[webpki_ring::RSA_PKCS1_2048_8192_SHA512],
        ),
        (
            SignatureScheme::RSA_PKCS1_SHA384,
            &[webpki_ring::RSA_PKCS1_2048_8192_SHA384],
        ),
        (
            SignatureScheme::RSA_PKCS1_SHA256,
            &[webpki_ring::RSA_PKCS1_2048_8192_SHA256],
        ),
    ],
};

/// ring's system randomness, as rustls' ring provider draws it.
#[derive(Debug)]
struct Random;

impl SecureRandom for Random {
    fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
        ::ring::rand::SecureRandom::fill(&::ring::rand::SystemRandom::new(), buf)
            .map_err(|_| GetRandomFailed)
    }
}

/// The keys ring signs with, as rustls' ring provider loads them: the DER wiped once read.
#[derive(Debug)]
struct Keys;

impl KeyProvider for Keys {
    fn load_private_key(&self, key: PrivateKeyDer<'static>) -> Result<Arc<dyn SigningKey>, Error> {
        ring::sign::any_supported_type(&Zeroizing::new(key))
    }
}

/// The ALPN protocol of DNS over TLS (RFC 9461 §4.1, RFC 7301).
const ALPN_DOT: &[u8] = b"dot";

/// The ALPN protocol of DNS over QUIC (RFC 9250 §4.1.1).
pub(crate) const ALPN_DOQ: &[u8] = b"doq";

/// The ALPN protocol of HTTP/3, which DNS over HTTPS goes over (RFC 9114 §3.1, RFC 8484 §5.2).
pub(crate) const ALPN_H3: &[u8] = b"h3";

/// The certificate a server presents, which may be replaced while it serves: each handshake takes the one
/// current then.
#[derive(Debug)]
pub struct Presented(RwLock<Arc<CertifiedKey>>);

impl Presented {
    /// Presents `chain`, the server's certificate first, signed with `key`.
    ///
    /// # Errors
    ///
    /// rustls' [`Error`] for a key ring cannot sign with, or which is not that of the first certificate.
    pub fn new(
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> Result<Self, Error> {
        let certified = CertifiedKey::from_der(chain, key, &provider())?;
        Ok(Self(RwLock::new(Arc::new(certified))))
    }

    /// Presents what `with` presents, from the next handshake on.
    pub fn replace(&self, with: Self) {
        let certified = with.0.into_inner().unwrap_or_else(PoisonError::into_inner);
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = certified;
    }
}

impl ResolvesServerCert for Presented {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(
            &self.0.read().unwrap_or_else(PoisonError::into_inner),
        ))
    }
}

/// The acceptor of TLS sessions presenting `presented`, for DNS over TLS.
///
/// # Errors
///
/// rustls' [`Error`], never with ring's defaults.
pub fn acceptor(presented: Arc<Presented>) -> Result<Acceptor, Error> {
    let Pair { classical, hybrid } = server_configs(presented, DEFAULT_VERSIONS, ALPN_DOT)?;
    Ok(Acceptor(Pair {
        classical: Arc::new(classical),
        hybrid: Arc::new(hybrid),
    }))
}

/// The configuration of QUIC connections presenting `presented`, for DNS over QUIC: without 0-RTT, which a
/// replayed query could use (RFC 9250 §4.5).
///
/// # Errors
///
/// As [`acceptor`].
pub fn quic_server_config(presented: Arc<Presented>) -> Result<ServerConfig, Error> {
    quic_server(presented, ALPN_DOQ)
}

/// The configuration of QUIC connections presenting `presented`, for DNS over HTTPS over HTTP/3 (RFC 8484 §5.2,
/// RFC 9114 §3.1): as [`quic_server_config`], with ALPN `h3`.
///
/// # Errors
///
/// As [`acceptor`].
pub fn h3_server_config(presented: Arc<Presented>) -> Result<ServerConfig, Error> {
    quic_server(presented, ALPN_H3)
}

/// [`quic_server_config`] offering `alpn` alone.
fn quic_server(presented: Arc<Presented>, alpn: &[u8]) -> Result<ServerConfig, Error> {
    let Pair { classical, hybrid } = server_configs(presented, &[&TLS13], alpn)?;
    let quic = |config: rustls::ServerConfig| {
        QuicServerConfig::try_from(config)
            .map(Arc::new)
            .map_err(|error| Error::General(error.to_string()))
    };
    let crypto = QuicServer(Pair {
        classical: quic(classical)?,
        hybrid: quic(hybrid)?,
    });
    Ok(ServerConfig::with_crypto(Arc::new(crypto)))
}

/// The two configurations of servers presenting `presented`, over `versions`, offering `alpn` alone (a client
/// asking for another protocol is refused): alike but for the key exchange groups, sharing the certificate, the
/// sessions stored and the ticket keys, so that a session resumes whichever a connection takes.
fn server_configs(
    presented: Arc<Presented>,
    versions: &[&'static SupportedProtocolVersion],
    alpn: &[u8],
) -> Result<Pair<rustls::ServerConfig>, Error> {
    let presented: Arc<dyn ResolvesServerCert> = presented;
    let build = |provider: &Arc<CryptoProvider>| -> Result<rustls::ServerConfig, Error> {
        let mut config = rustls::ServerConfig::builder_with_provider(Arc::clone(provider))
            .with_protocol_versions(versions)?
            .with_no_client_auth()
            .with_cert_resolver(Arc::clone(&presented));
        config.alpn_protocols = vec![alpn.to_vec()];
        Ok(config)
    };
    let hybrid = build(&PROVIDER)?;
    let mut classical = build(&CLASSICAL)?;
    classical.session_storage = Arc::clone(&hybrid.session_storage);
    classical.ticketer = Arc::clone(&hybrid.ticketer);
    Ok(Pair { classical, hybrid })
}

/// The connector of TLS sessions trusting `trust`.
///
/// # Errors
///
/// rustls' [`Error`] when the trust store cannot be read, or holds no certificate rustls takes.
pub(crate) fn connector(trust: &Trust) -> Result<TlsConnector, Error> {
    let config = client_config(trust, DEFAULT_VERSIONS, ALPN_DOT)?;
    Ok(TlsConnector::from(Arc::new(config)))
}

/// The TLS configuration of QUIC connections trusting `trust`, asking for `alpn`.
///
/// # Errors
///
/// As [`connector`].
pub(crate) fn quic_config(trust: &Trust, alpn: &[u8]) -> Result<ClientConfig, Error> {
    client_config(trust, &[&TLS13], alpn)
}

/// The configuration of clients trusting `trust`, over `versions`, asking for `alpn`.
fn client_config(
    trust: &Trust,
    versions: &[&'static SupportedProtocolVersion],
    alpn: &[u8],
) -> Result<ClientConfig, Error> {
    let provider = provider();
    let builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(versions)?;
    let mut config = match trust {
        Trust::System => {
            let verifier = rustls_platform_verifier::Verifier::new(provider)?;
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(verifier))
                .with_no_client_auth()
        }
        Trust::Roots(certificates) => {
            let mut roots = RootCertStore::empty();
            let (added, _) = roots.add_parsable_certificates(certificates.iter().cloned());
            if added == 0 {
                return Err(Error::General(
                    "no certificate authority to trust".to_owned(),
                ));
            }
            builder.with_root_certificates(roots).with_no_client_auth()
        }
        Trust::Anyone => builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Anyone(provider)))
            .with_no_client_auth(),
    };
    config.alpn_protocols = vec![alpn.to_vec()];
    Ok(config)
}

/// Takes any certificate, still checking the handshake's signatures with it: [`Trust::Anyone`].
#[derive(Debug)]
struct Anyone(Arc<CryptoProvider>);

impl ServerCertVerifier for Anyone {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(
            message,
            certificate,
            signature,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(
            message,
            certificate,
            signature,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use compio::rustls::pki_types::{AlgorithmIdentifier, SignatureVerificationAlgorithm};
    use compio::rustls::{CipherSuite, NamedGroup, SupportedCipherSuite};

    use super::*;

    /// rustls' ring provider, deprecated: the reference our own must match but for the key exchange groups. The
    /// test goes when rustls drops it.
    #[expect(deprecated, reason = "the provider ours is compared with")]
    fn rustls_ring() -> CryptoProvider {
        ring::default_provider()
    }

    /// Signature algorithms by their public key and signature identifiers, which they have no equality but.
    type Ids = Vec<(AlgorithmIdentifier, AlgorithmIdentifier)>;

    fn ids(algorithms: &[&dyn SignatureVerificationAlgorithm]) -> Ids {
        algorithms
            .iter()
            .map(|a| (a.public_key_alg_id(), a.signature_alg_id()))
            .collect()
    }

    /// `algorithms.all` and `algorithms.mapping`, comparable.
    fn signatures(algorithms: &WebPkiSupportedAlgorithms) -> (Ids, Vec<(SignatureScheme, Ids)>) {
        let mapping = algorithms
            .mapping
            .iter()
            .map(|(scheme, algorithms)| (*scheme, ids(algorithms)))
            .collect();
        (ids(algorithms.all), mapping)
    }

    fn suites(provider: &CryptoProvider) -> Vec<CipherSuite> {
        provider
            .cipher_suites
            .iter()
            .map(SupportedCipherSuite::suite)
            .collect()
    }

    fn groups(provider: &CryptoProvider) -> Vec<NamedGroup> {
        provider.kx_groups.iter().map(|g| g.name()).collect()
    }

    /// S1 of D238: no P-384, which a rustls server ranks above X25519 and P-256.
    #[test]
    fn the_providers_are_rustls_ring_one_but_for_the_groups() {
        let theirs = rustls_ring();
        for (ours, expected) in [
            (
                &*PROVIDER,
                vec![
                    NamedGroup::X25519MLKEM768,
                    NamedGroup::X25519,
                    NamedGroup::secp256r1,
                ],
            ),
            (&*CLASSICAL, vec![NamedGroup::X25519, NamedGroup::secp256r1]),
        ] {
            assert_eq!(suites(ours), suites(&theirs));
            assert_eq!(
                signatures(&ours.signature_verification_algorithms),
                signatures(&theirs.signature_verification_algorithms)
            );
            assert_eq!(ours.fips(), theirs.fips());
            assert_eq!(groups(ours), expected);
        }
        assert!(Arc::ptr_eq(&provider(), &provider()));
    }

    /// A server's two configurations differ in their key exchange groups alone: the knobs rustls has, the
    /// certificate, the sessions and the ticket keys are the same.
    #[test]
    fn a_servers_configurations_differ_in_their_groups_alone() {
        let certificates = dedens_testkit::certificates::certificates();
        let presented = Presented::new(vec![certificates.server], certificates.key).expect("a key");
        let Pair { classical, hybrid } =
            server_configs(Arc::new(presented), DEFAULT_VERSIONS, ALPN_DOT).expect("built");
        assert_eq!(groups(classical.crypto_provider()), groups(&CLASSICAL));
        assert_eq!(groups(hybrid.crypto_provider()), groups(&PROVIDER));
        assert_eq!(
            suites(classical.crypto_provider()),
            suites(hybrid.crypto_provider())
        );
        let knobs = |c: &rustls::ServerConfig| {
            (
                (
                    c.alpn_protocols.clone(),
                    c.max_fragment_size,
                    c.ignore_client_order,
                    c.max_early_data_size,
                ),
                (
                    c.send_half_rtt_data,
                    c.send_tls13_tickets,
                    c.max_tls13_tickets,
                    c.require_ems,
                    c.enable_secret_extraction,
                    c.cert_compressors.len(),
                    c.cert_decompressors.len(),
                ),
            )
        };
        assert_eq!(knobs(&classical), knobs(&hybrid));
        assert_eq!(classical.alpn_protocols, [ALPN_DOT]);
        assert!(Arc::ptr_eq(&classical.cert_resolver, &hybrid.cert_resolver));
        assert!(Arc::ptr_eq(
            &classical.session_storage,
            &hybrid.session_storage
        ));
        assert!(Arc::ptr_eq(&classical.ticketer, &hybrid.ticketer));
    }

    /// The provider's randomness is drawn: two 32-byte draws, of the size of a TLS random, differ.
    #[test]
    fn the_randomness_is_drawn() {
        let (mut a, mut b) = ([0_u8; 32], [0_u8; 32]);
        provider().secure_random.fill(&mut a).expect("a draw");
        provider().secure_random.fill(&mut b).expect("a draw");
        assert_ne!(a, b);
    }
}
