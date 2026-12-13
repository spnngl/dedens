//! Certificates made for the TLS, QUIC and HTTPS tests, none checked in (D60).

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use compio::rustls::crypto::{
    ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup,
};
use compio::rustls::ffdhe_groups::FfdheGroup;
use compio::rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use compio::rustls::{Error, NamedGroup, ProtocolVersion, ServerConfig, SupportedProtocolVersion};
use dedens_net::client::Server;
use dedens_net::tls::{self, Acceptor, Presented, provider};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair};

/// The name the server's certificate holds, with 127.0.0.1.
pub const NAME: &str = "dns.example";

/// A certificate authority, and the server's certificate it signed, with its key.
pub struct Certificates {
    /// The authority.
    pub ca: CertificateDer<'static>,
    /// The authority in PEM, for a client reading it from a file.
    pub ca_pem: String,
    /// The server's certificate, for [`NAME`] and 127.0.0.1.
    pub server: CertificateDer<'static>,
    /// The server's key.
    pub key: PrivateKeyDer<'static>,
    /// The server's certificate in PEM, for a server reading it from a file.
    pub server_pem: String,
    /// The server's key in PEM, for a server reading it from a file.
    pub key_pem: String,
}

impl Certificates {
    /// A server configuration with the server's certificate, for TLS versions `versions` and protocols `alpn`.
    ///
    /// # Panics
    ///
    /// When rustls refuses the versions or the certificate.
    #[must_use]
    pub fn config(
        &self,
        versions: &[&'static SupportedProtocolVersion],
        alpn: &[u8],
    ) -> ServerConfig {
        self.config_with(provider(), versions, alpn)
    }

    /// [`Certificates::config`] on `provider`, a server of other key exchange groups.
    ///
    /// # Panics
    ///
    /// When rustls refuses the versions or the certificate.
    #[must_use]
    pub fn config_with(
        &self,
        provider: Arc<CryptoProvider>,
        versions: &[&'static SupportedProtocolVersion],
        alpn: &[u8],
    ) -> ServerConfig {
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .expect("TLS versions")
            .with_no_client_auth()
            .with_single_cert(vec![self.server.clone()], self.key.clone_key())
            .expect("a server configuration");
        config.alpn_protocols = vec![alpn.to_vec()];
        config
    }

    /// The server's certificate, presented as `dedensd` presents its own.
    ///
    /// # Panics
    ///
    /// When rustls refuses the certificate.
    #[must_use]
    pub fn presented(&self) -> Arc<Presented> {
        let presented = Presented::new(vec![self.server.clone()], self.key.clone_key());
        Arc::new(presented.expect("a certificate"))
    }

    /// The DNS over TLS acceptor of `dedensd` presenting the server's certificate.
    ///
    /// # Panics
    ///
    /// When rustls refuses the certificate.
    #[must_use]
    pub fn acceptor(&self) -> Acceptor {
        tls::acceptor(self.presented()).expect("an acceptor")
    }
}

/// A new authority and server certificate.
///
/// # Panics
///
/// When rcgen fails to make a key or a certificate.
#[must_use]
pub fn certificates() -> Certificates {
    let mut params = CertificateParams::new(Vec::<String>::new()).expect("CA parameters");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    // A name of its own: under rcgen's default, the server's, OpenSSL takes the server's certificate as self-signed.
    params
        .distinguished_name
        .push(DnType::CommonName, "dedens test authority");
    let ca =
        CertifiedIssuer::self_signed(params, KeyPair::generate().expect("a key")).expect("a CA");
    let key = KeyPair::generate().expect("a key");
    let server = CertificateParams::new(vec![NAME.to_owned(), "127.0.0.1".to_owned()])
        .expect("server parameters")
        .signed_by(&key, &ca)
        .expect("a server certificate");
    Certificates {
        ca: ca.der().clone(),
        ca_pem: ca.pem(),
        server: server.der().clone(),
        key: PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        server_pem: server.pem(),
        key_pem: key.serialize_pem(),
    }
}

/// The tree's provider (D238) with the key exchange groups `groups` alone, in that order.
#[must_use]
pub fn offering(groups: &[&'static dyn SupportedKxGroup]) -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        kx_groups: groups.to_vec(),
        ..CryptoProvider::clone(&provider())
    })
}

/// The key exchanges of the client of a [`recording`] provider.
#[derive(Debug, Default)]
pub struct Exchanges(Mutex<Record>);

/// What [`Exchanges`] saw.
#[derive(Debug, Default)]
struct Record {
    /// A share's key was read, to be sent in a `ClientHello`.
    sent: bool,
    /// A share was started after one was sent.
    retried: bool,
    /// The group completed with the server's share.
    completed: Option<NamedGroup>,
}

impl Exchanges {
    /// The group the server took.
    ///
    /// # Panics
    ///
    /// When no handshake completed.
    #[must_use]
    pub fn taken(&self) -> NamedGroup {
        lock(&self.0).completed.expect("a completed key exchange")
    }

    /// Whether the server asked for another share (RFC 8446 §4.1.4): rustls starts the shares of the first
    /// `ClientHello` before it reads their keys, and that of a retry after.
    #[must_use]
    pub fn retried(&self) -> bool {
        lock(&self.0).retried
    }
}

/// `mutex`'s value, a panic of another test thread notwithstanding.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// [`offering`] `groups`, each recording its exchanges, for a client whose [`ClientConnection`] is out of reach, as
/// QUIC's is: the provider, and what its groups record.
///
/// [`ClientConnection`]: compio::rustls::ClientConnection
#[must_use]
pub fn recording(
    groups: &[&'static dyn SupportedKxGroup],
) -> (Arc<CryptoProvider>, Arc<Exchanges>) {
    let exchanges = Arc::new(Exchanges::default());
    let recorded: Vec<&'static dyn SupportedKxGroup> = groups
        .iter()
        .map(|&inner| -> &'static dyn SupportedKxGroup {
            // rustls takes groups for `'static`: each test's few leak.
            Box::leak(Box::new(Recorded {
                inner,
                exchanges: Arc::clone(&exchanges),
            }))
        })
        .collect();
    (offering(&recorded), exchanges)
}

/// A group recording its exchanges.
#[derive(Debug)]
struct Recorded {
    inner: &'static dyn SupportedKxGroup,
    exchanges: Arc<Exchanges>,
}

impl SupportedKxGroup for Recorded {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        {
            let mut record = lock(&self.exchanges.0);
            record.retried |= record.sent;
        }
        Ok(Box::new(Active {
            inner: self.inner.start()?,
            exchanges: Arc::clone(&self.exchanges),
        }))
    }

    fn start_and_complete(&self, peer: &[u8]) -> Result<CompletedKeyExchange, Error> {
        self.inner.start_and_complete(peer)
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        self.inner.ffdhe_group()
    }

    fn name(&self) -> NamedGroup {
        self.inner.name()
    }

    fn fips(&self) -> bool {
        self.inner.fips()
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        self.inner.usable_for_version(version)
    }
}

/// The client's half of a [`Recorded`] exchange.
struct Active {
    inner: Box<dyn ActiveKeyExchange>,
    exchanges: Arc<Exchanges>,
}

impl ActiveKeyExchange for Active {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        lock(&self.exchanges.0).completed = Some(self.inner.group());
        self.inner.complete(peer)
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        self.inner.hybrid_component()
    }

    fn complete_hybrid_component(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        let (group, _) = self
            .inner
            .hybrid_component()
            .expect("rustls completes a component offered");
        lock(&self.exchanges.0).completed = Some(group);
        self.inner.complete_hybrid_component(peer)
    }

    fn pub_key(&self) -> &[u8] {
        lock(&self.exchanges.0).sent = true;
        self.inner.pub_key()
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        self.inner.ffdhe_group()
    }

    fn group(&self) -> NamedGroup {
        self.inner.group()
    }
}

/// The server at `addr`, its certificate to hold `name`.
///
/// # Panics
///
/// When `name` is no valid server name.
#[must_use]
pub fn named(addr: SocketAddr, name: &'static str) -> Server {
    Server {
        addr,
        name: Some(ServerName::try_from(name).expect("a server name")),
        doh: None,
        docpath: Vec::new(),
    }
}
