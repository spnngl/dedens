//! The TLS key exchange groups (D238): one exchange in each group alone (the client's key pair, the server's share
//! and secret, the client's secret), the server's half alone (its share and secret for a client's share, what
//! `dedensd` computes per connection), and a whole TLS 1.3 handshake in memory between a client and a server of the
//! tree's groups, certificate checked, no resumption. A server is of one configuration, or of `dedensd`'s two, the
//! `ClientHello` read first to choose one as over TCP; [`client_hello_read`] is what QUIC adds to that, a second
//! reading of the `ClientHello`.

use std::hint::black_box;
use std::sync::Arc;

use compio::rustls::client::Resumption;
use compio::rustls::crypto::ring::kx_group::{SECP256R1, X25519};
use compio::rustls::crypto::{CompletedKeyExchange, SharedSecret, SupportedKxGroup};
use compio::rustls::pki_types::ServerName;
use compio::rustls::server::Acceptor;
use compio::rustls::version::TLS13;
use compio::rustls::{
    ClientConfig, ClientConnection, Connection, NamedGroup, RootCertStore, ServerConfig,
    ServerConnection,
};
use dedens_net::tls::{Exchange, HelloReader, X25519MLKEM768};
use dedens_testkit::certificates::{Certificates, NAME, certificates, offering};
use divan::Bencher;

#[global_allocator]
static ALLOC: divan::AllocProfiler = divan::AllocProfiler::system();

fn main() {
    divan::main();
}

/// One key exchange in `group`: both sides' secrets.
fn exchange(group: &dyn SupportedKxGroup) -> (SharedSecret, SharedSecret) {
    let client = group.start().expect("a key pair");
    let server = group
        .start_and_complete(client.pub_key())
        .expect("the server's share");
    let secret = client.complete(&server.pub_key).expect("the secret");
    (secret, server.secret)
}

#[divan::bench]
fn exchange_x25519() -> (SharedSecret, SharedSecret) {
    exchange(black_box(X25519))
}

#[divan::bench]
fn exchange_p256() -> (SharedSecret, SharedSecret) {
    exchange(black_box(SECP256R1))
}

#[divan::bench]
fn exchange_x25519mlkem768() -> (SharedSecret, SharedSecret) {
    exchange(black_box(X25519MLKEM768))
}

/// The server's half of an exchange in `group`, for one client share.
fn server_half(bencher: Bencher<'_, '_>, group: &'static dyn SupportedKxGroup) {
    let client = group.start().expect("a key pair");
    let share = client.pub_key().to_vec();
    bencher.bench(|| -> CompletedKeyExchange {
        black_box(group)
            .start_and_complete(black_box(&share))
            .expect("the server's share")
    });
}

#[divan::bench]
fn server_x25519(bencher: Bencher<'_, '_>) {
    server_half(bencher, X25519);
}

#[divan::bench]
fn server_x25519mlkem768(bencher: Bencher<'_, '_>) {
    server_half(bencher, X25519MLKEM768);
}

/// OpenSSL's `ClientHello` of its default groups, captured by `just tls-capture`, read for the configuration it takes.
#[divan::bench]
fn client_hello_read(bencher: Bencher<'_, '_>) {
    let file = dedens_testkit::path("tls/openssl-default-cloudflare.client_hello");
    let hello = std::fs::read(file).expect("a capture");
    bencher.bench(|| {
        let exchange = HelloReader::default().read(black_box(&hello));
        assert_eq!(exchange, Some(Exchange::Classical));
    });
}

/// The server of a handshake: one configuration, or `dedensd`'s two.
enum Server {
    Single(Arc<ServerConfig>),
    Chosen {
        classical: Arc<ServerConfig>,
        hybrid: Arc<ServerConfig>,
    },
}

/// A client offering `groups`, both of TLS 1.3, the client trusting the server's authority and resuming no session.
fn client(
    certificates: &Certificates,
    groups: &[&'static dyn SupportedKxGroup],
) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.add(certificates.ca.clone()).expect("a root");
    let mut client = ClientConfig::builder_with_provider(offering(groups))
        .with_protocol_versions(&[&TLS13])
        .expect("TLS 1.3")
        .with_root_certificates(roots)
        .with_no_client_auth();
    client.resumption = Resumption::disabled();
    client.alpn_protocols = vec![b"dot".to_vec()];
    Arc::new(client)
}

/// The server of the tree's groups, or `chosen`, of `dedensd`'s two configurations.
fn server(certificates: &Certificates, chosen: bool) -> Server {
    let hybrid = Arc::new(certificates.config(&[&TLS13], b"dot"));
    if !chosen {
        return Server::Single(hybrid);
    }
    let classical = offering(&[X25519, SECP256R1]);
    let classical = Arc::new(certificates.config_with(classical, &[&TLS13], b"dot"));
    Server::Chosen { classical, hybrid }
}

/// The bytes `from` has to send.
fn sent(from: &mut Connection) -> Vec<u8> {
    let mut bytes = Vec::new();
    while from.wants_write() {
        from.write_tls(&mut bytes).expect("written");
    }
    bytes
}

/// `bytes`, read by `to`.
fn read(bytes: &[u8], to: &mut Connection) {
    let mut rest = bytes;
    while !rest.is_empty() {
        to.read_tls(&mut rest).expect("read");
        to.process_new_packets().expect("a valid flight");
    }
}

/// The server's connection for the client's first flight `hello`.
fn accept(server: &Server, hello: &[u8]) -> Connection {
    let connection = match server {
        Server::Single(config) => ServerConnection::new(Arc::clone(config)).expect("a connection"),
        Server::Chosen { classical, hybrid } => {
            let mut acceptor = Acceptor::default();
            let mut rest = hello;
            let accepted = loop {
                acceptor.read_tls(&mut rest).expect("read");
                if let Some(accepted) = acceptor.accept().expect("a ClientHello") {
                    break accepted;
                }
            };
            let config = match Exchange::of(accepted.client_hello().named_groups()) {
                Exchange::Classical => classical,
                Exchange::Hybrid => hybrid,
            };
            let connection = accepted.into_connection(Arc::clone(config));
            return Connection::from(connection.expect("a connection"));
        }
    };
    let mut connection = Connection::from(connection);
    read(hello, &mut connection);
    connection
}

/// A full handshake between `client` and `server`: the group they agreed on.
fn handshake(client: &Arc<ClientConfig>, server: &Server) -> NamedGroup {
    let name = ServerName::try_from(NAME).expect("a server name");
    let mut client = Connection::from(
        ClientConnection::new(Arc::clone(client), name).expect("a client connection"),
    );
    let mut server = accept(server, &sent(&mut client));
    while client.is_handshaking() || server.is_handshaking() {
        read(&sent(&mut server), &mut client);
        read(&sent(&mut client), &mut server);
    }
    client
        .negotiated_key_exchange_group()
        .expect("a group")
        .name()
}

/// [`handshake`]s of a client offering `groups` with a server, `chosen` or not, checked to agree on `expected`.
fn handshakes(
    bencher: Bencher<'_, '_>,
    groups: &[&'static dyn SupportedKxGroup],
    chosen: bool,
    expected: NamedGroup,
) {
    let certificates = certificates();
    let (client, server) = (client(&certificates, groups), server(&certificates, chosen));
    assert_eq!(handshake(&client, &server), expected);
    bencher.bench(|| handshake(black_box(&client), black_box(&server)));
}

#[divan::bench]
fn handshake_x25519(bencher: Bencher<'_, '_>) {
    handshakes(bencher, &[X25519], false, NamedGroup::X25519);
}

#[divan::bench]
fn handshake_hybrid_first(bencher: Bencher<'_, '_>) {
    let groups = [X25519MLKEM768, X25519, SECP256R1];
    handshakes(bencher, &groups, false, NamedGroup::X25519MLKEM768);
}

#[divan::bench]
fn handshake_hybrid_alone(bencher: Bencher<'_, '_>) {
    handshakes(
        bencher,
        &[X25519MLKEM768],
        false,
        NamedGroup::X25519MLKEM768,
    );
}

#[divan::bench]
fn handshake_chosen_x25519(bencher: Bencher<'_, '_>) {
    handshakes(bencher, &[X25519], true, NamedGroup::X25519);
}

#[divan::bench]
fn handshake_chosen_hybrid_first(bencher: Bencher<'_, '_>) {
    let groups = [X25519MLKEM768, X25519, SECP256R1];
    handshakes(bencher, &groups, true, NamedGroup::X25519);
}

#[divan::bench]
fn handshake_chosen_hybrid_alone(bencher: Bencher<'_, '_>) {
    handshakes(bencher, &[X25519MLKEM768], true, NamedGroup::X25519MLKEM768);
}
