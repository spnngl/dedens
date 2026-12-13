//! A server's choice of configuration per `ClientHello` (D238): X25519 when the client lists it, X25519MLKEM768
//! otherwise.
//!
//! A rustls server takes, of the groups both sides have, the lowest `NamedGroup::rank` (post-quantum groups 0,
//! P-384 1, X25519 and P-256 2), ties in the client's order (rustls `server/hs.rs` `choose_suite_and_kx_group`,
//! `msgs/enums.rs`); the server's own order is never read. Its only say is whether it has a group. So each
//! listener holds two configurations built alike but for the provider's groups, and takes for each connection the
//! one [`Exchange::of`] its `ClientHello`.
//!
//! Over TCP, rustls' acceptor reads the `ClientHello` before a configuration is given ([`Acceptor`]). Over QUIC
//! the `ClientHello` comes in CRYPTO frames read by a session already started (RFC 9001 §4.1.3): [`QuicServer`]
//! starts one of the classical configuration, holds the frames back until [`HelloReader`] has the whole
//! `ClientHello`, then hands them to that session or to one of the hybrid configuration started in its place.

use std::any::Any;
use std::sync::Arc;
use std::{fmt, io};

use compio::io::util::Splittable;
use compio::io::{AsyncRead, AsyncWrite};
use compio::quic::crypto::rustls::QuicServerConfig;
use compio::quic::crypto::{
    self, ExportKeyingMaterialError, HeaderKey, KeyPair, Keys, PacketKey, ServerConfig as _,
    Session, UnsupportedVersion,
};
use compio::quic::{ConnectionId, Side};
use compio::rustls::{self, NamedGroup};
use compio::tls::{LazyConfigAcceptor, TlsStream};
use quinn_proto::TransportError;
use quinn_proto::transport_parameters::TransportParameters;

/// Which of a listener's two configurations a connection takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exchange {
    /// Without X25519MLKEM768, for a client listing X25519.
    Classical,
    /// With X25519MLKEM768, for a client listing no X25519.
    Hybrid,
}

impl Exchange {
    /// The configuration for a client listing the key exchange `groups` (RFC 8446 §4.2.7), `None` when it lists none.
    #[must_use]
    pub fn of(groups: Option<&[NamedGroup]>) -> Self {
        if groups.is_some_and(|groups| groups.contains(&NamedGroup::X25519)) {
            Self::Classical
        } else {
            Self::Hybrid
        }
    }
}

/// A value for each [`Exchange`].
#[derive(Debug, Clone)]
pub(super) struct Pair<T> {
    pub(super) classical: T,
    pub(super) hybrid: T,
}

impl<T> Pair<T> {
    fn get(&self, exchange: Exchange) -> &T {
        match exchange {
            Exchange::Classical => &self.classical,
            Exchange::Hybrid => &self.hybrid,
        }
    }
}

/// The acceptor of TLS sessions over TCP, each of the configuration [`Exchange::of`] its `ClientHello`.
#[derive(Debug, Clone)]
pub struct Acceptor(pub(super) Pair<Arc<rustls::ServerConfig>>);

impl Acceptor {
    /// The TLS session of `stream`, its handshake done.
    ///
    /// # Errors
    ///
    /// When reading or writing `stream` fails, or the handshake does.
    pub async fn accept<S>(&self, stream: S) -> io::Result<TlsStream<S>>
    where
        S: Splittable + 'static,
        S::ReadHalf: AsyncRead + Unpin,
        S::WriteHalf: AsyncWrite + Unpin,
    {
        let start = LazyConfigAcceptor::new(rustls::server::Acceptor::default(), stream).await?;
        let exchange = Exchange::of(start.client_hello().named_groups());
        start.into_stream(Arc::clone(self.0.get(exchange))).await
    }
}

/// The largest fragment of a TLS record (RFC 8446 §5.1).
const MAX_FRAGMENT: usize = 1 << 14;

/// The content type of a handshake record and the legacy version of a record (RFC 8446 §5.1).
const RECORD: [u8; 3] = [22, 3, 3];

/// The most CRYPTO bytes held for a `ClientHello`: a handshake header (4 bytes) and a body of the largest length it
/// can declare (0xffff), past which rustls refuses anyway (`MAX_HANDSHAKE_SIZE`). Naming it keeps the bound ours,
/// not rustls'.
const MAX_HELLO: usize = 0x1_0003;

/// The `ClientHello` of a QUIC connection, read from its CRYPTO frames for its [`Exchange`].
///
/// rustls' acceptor reads it, fed the frames' bytes in TLS records as they come. One it refuses, or longer than
/// rustls reads (64 KiB), is [`Exchange::Classical`], whose session then refuses it as it would have.
#[derive(Default)]
pub struct HelloReader(rustls::server::Acceptor);

impl fmt::Debug for HelloReader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HelloReader").finish_non_exhaustive()
    }
}

impl HelloReader {
    /// The exchange once `crypto`, the next bytes of the Initial CRYPTO stream, ends the `ClientHello`; `None`
    /// before.
    ///
    /// Once it has answered, it reads no more: every later call answers [`Exchange::Classical`].
    ///
    /// # Panics
    ///
    /// Never: a fragment is at most 2^14 bytes, which a `u16` holds.
    pub fn read(&mut self, crypto: &[u8]) -> Option<Exchange> {
        for fragment in crypto.chunks(MAX_FRAGMENT) {
            let length = u16::try_from(fragment.len()).expect("a fragment of at most 2^14 bytes");
            let [high, low] = length.to_be_bytes();
            let header = [RECORD[0], RECORD[1], RECORD[2], high, low];
            let mut record = io::Read::chain(&header[..], fragment);
            loop {
                match self.0.read_tls(&mut record) {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(_) => return Some(Exchange::Classical),
                }
                match self.0.accept() {
                    Ok(None) => {}
                    Ok(Some(accepted)) => {
                        return Some(Exchange::of(accepted.client_hello().named_groups()));
                    }
                    Err(_) => return Some(Exchange::Classical),
                }
            }
        }
        None
    }
}

/// The crypto of a QUIC server, each session of the configuration [`Exchange::of`] its `ClientHello`.
///
/// Both configurations share the Initial keys and the Retry integrity tag, which follow from the QUIC version alone
/// (RFC 9001 §5.2, §5.8).
pub(super) struct QuicServer(pub(super) Pair<Arc<QuicServerConfig>>);

impl crypto::ServerConfig for QuicServer {
    fn initial_keys(
        &self,
        version: u32,
        dst_cid: &ConnectionId,
    ) -> Result<Keys, UnsupportedVersion> {
        self.0.classical.initial_keys(version, dst_cid)
    }

    fn retry_tag(&self, version: u32, orig_dst_cid: &ConnectionId, packet: &[u8]) -> [u8; 16] {
        self.0.classical.retry_tag(version, orig_dst_cid, packet)
    }

    fn start_session(
        self: Arc<Self>,
        version: u32,
        params: &TransportParameters,
    ) -> Box<dyn Session> {
        let session = Arc::clone(&self.0.classical).start_session(version, params);
        let pending = Pending {
            reader: HelloReader::default(),
            received: Vec::new(),
            version,
            params: *params,
            hybrid: Arc::clone(&self.0.hybrid),
        };
        Box::new(Choosing {
            session,
            pending: Some(Box::new(pending)),
        })
    }
}

/// A QUIC server session: the classical one until the `ClientHello` is whole, then the one it chose.
struct Choosing {
    /// The session every call but [`Session::read_handshake`] goes to.
    session: Box<dyn Session>,
    /// The `ClientHello` being read, until it is whole.
    pending: Option<Box<Pending>>,
}

/// What a session of the hybrid configuration is started with, and the CRYPTO bytes held back for it.
struct Pending {
    reader: HelloReader,
    received: Vec<u8>,
    version: u32,
    params: TransportParameters,
    hybrid: Arc<QuicServerConfig>,
}

impl Pending {
    /// Holds `buf`, the next CRYPTO bytes, and answers [`HelloReader::read`], or [`Exchange::Classical`] once more
    /// than [`MAX_HELLO`] bytes are held: the classical session refuses what is not a `ClientHello`.
    fn read(&mut self, buf: &[u8]) -> Option<Exchange> {
        self.received.extend_from_slice(buf);
        if self.received.len() > MAX_HELLO {
            return Some(Exchange::Classical);
        }
        self.reader.read(buf)
    }
}

impl Session for Choosing {
    fn initial_keys(&self, dst_cid: &ConnectionId, side: Side) -> Keys {
        self.session.initial_keys(dst_cid, side)
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        self.session.handshake_data()
    }

    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        self.session.peer_identity()
    }

    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
        self.session.early_crypto()
    }

    fn early_data_accepted(&self) -> Option<bool> {
        self.session.early_data_accepted()
    }

    fn is_handshaking(&self) -> bool {
        self.session.is_handshaking()
    }

    fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, TransportError> {
        let Some(mut pending) = self.pending.take() else {
            return self.session.read_handshake(buf);
        };
        match pending.read(buf) {
            None => {
                self.pending = Some(pending);
                Ok(false)
            }
            Some(exchange) => {
                if exchange == Exchange::Hybrid {
                    self.session = pending
                        .hybrid
                        .start_session(pending.version, &pending.params);
                }
                self.session.read_handshake(&pending.received)
            }
        }
    }

    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        self.session.transport_parameters()
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        self.session.write_handshake(buf)
    }

    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
        self.session.next_1rtt_keys()
    }

    fn is_valid_retry(&self, orig_dst_cid: &ConnectionId, header: &[u8], payload: &[u8]) -> bool {
        self.session.is_valid_retry(orig_dst_cid, header, payload)
    }

    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), ExportKeyingMaterialError> {
        self.session.export_keying_material(output, label, context)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls;

    #[test]
    fn x25519_listed_is_the_classical_configuration() {
        let (hybrid, x25519, p256) = (
            NamedGroup::X25519MLKEM768,
            NamedGroup::X25519,
            NamedGroup::secp256r1,
        );
        let cases: [(Option<&[NamedGroup]>, _); 6] = [
            (Some(&[hybrid, x25519]), Exchange::Classical),
            (Some(&[x25519, hybrid]), Exchange::Classical),
            (Some(&[p256, x25519]), Exchange::Classical),
            (Some(&[hybrid]), Exchange::Hybrid),
            (Some(&[p256]), Exchange::Hybrid),
            (None, Exchange::Hybrid),
        ];
        for (groups, exchange) in cases {
            assert_eq!(Exchange::of(groups), exchange, "{groups:?}");
        }
    }

    /// OpenSSL's `ClientHello`s of `just tls-capture`, whole, in Initial packets' worth and a byte at a time.
    #[test]
    fn captured_client_hellos_are_read_however_cut() {
        for (kind, exchange) in [
            ("default", Exchange::Classical),
            ("classical", Exchange::Classical),
            ("hybrid", Exchange::Hybrid),
        ] {
            for server in ["cloudflare", "google"] {
                let file = format!("tls/openssl-{kind}-{server}.client_hello");
                let hello = std::fs::read(dedens_testkit::path(&file)).expect("a capture");
                for size in [hello.len(), 1200, 1] {
                    let mut reader = HelloReader::default();
                    let read: Vec<_> = hello.chunks(size).map(|cut| reader.read(cut)).collect();
                    let (last, before) = read.split_last().expect("a cut");
                    assert_eq!(*last, Some(exchange), "{file} in {size}");
                    assert!(before.iter().all(Option::is_none), "{file} in {size}");
                }
            }
        }
    }

    /// A session handshakes until rustls says it no longer does: quinn takes the connection as made the first time
    /// a session says so (RFC 9001 §4.1.1), however little of the `ClientHello` it has read.
    #[test]
    fn a_session_handshakes_from_its_start() {
        let certificates = dedens_testkit::certificates::certificates();
        let presented = tls::Presented::new(vec![certificates.server], certificates.key);
        let config = tls::quic_server_config(Arc::new(presented.expect("a key"))).expect("built");
        let params = TransportParameters::read(Side::Server, &mut &[][..]).expect("the defaults");
        let session = Arc::clone(&config.crypto).start_session(1, &params);
        assert!(session.is_handshaking());
    }

    /// What a session of the hybrid configuration is started with, holding nothing yet.
    fn pending() -> Pending {
        let certificates = dedens_testkit::certificates::certificates();
        let presented = tls::Presented::new(vec![certificates.server], certificates.key);
        let configs = tls::server_configs(
            Arc::new(presented.expect("a key")),
            &[&rustls::version::TLS13],
            b"doq",
        )
        .expect("built");
        let hybrid = QuicServerConfig::try_from(configs.hybrid).expect("a QUIC configuration");
        Pending {
            reader: HelloReader::default(),
            received: Vec::new(),
            version: 1,
            params: TransportParameters::read(Side::Server, &mut &[][..]).expect("the defaults"),
            hybrid: Arc::new(hybrid),
        }
    }

    /// A `ClientHello` declaring the longest body, then zeros as a client sends them, never whole in time: the bytes
    /// held stop at [`MAX_HELLO`], whatever rustls does with them.
    #[test]
    fn a_client_hello_that_never_ends_is_held_to_a_bound() {
        let mut pending = pending();
        let mut hello = vec![0; MAX_HELLO + 1200];
        hello[..4].copy_from_slice(&[1, 0, 0xff, 0xff]);
        let mut answer = None;
        for chunk in hello.chunks(1200) {
            answer = pending.read(chunk);
            if answer.is_some() {
                break;
            }
            assert!(pending.received.len() <= MAX_HELLO);
        }
        assert_eq!(answer, Some(Exchange::Classical));
        assert!(pending.received.len() <= MAX_HELLO + 1200);
    }

    /// The bound is exact: [`MAX_HELLO`] bytes are held, one more is refused. A reader of a hello declaring the
    /// longest body answers neither (rustls needs the rest), so the answer at one byte more is the bound's.
    #[test]
    fn the_bound_is_met_but_not_passed() {
        let mut at = pending();
        at.received = vec![0; MAX_HELLO - 1];
        assert_eq!(at.read(&[0]), None, "{MAX_HELLO} bytes");
        let mut past = pending();
        past.received = vec![0; MAX_HELLO];
        assert_eq!(
            past.read(&[0]),
            Some(Exchange::Classical),
            "{MAX_HELLO} + 1 bytes"
        );
    }

    #[test]
    fn what_rustls_refuses_is_the_classical_configuration() {
        let hello = std::fs::read(dedens_testkit::path(
            "tls/openssl-hybrid-google.client_hello",
        ))
        .expect("a capture");
        let mut server_hello = hello.clone();
        server_hello[0] = 2;
        for crypto in [server_hello.as_slice(), &[0xff; 8]] {
            assert_eq!(
                HelloReader::default().read(crypto),
                Some(Exchange::Classical)
            );
        }
        assert_eq!(HelloReader::default().read(&hello[..hello.len() - 1]), None);
    }
}
