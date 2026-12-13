//! The TLS key exchange groups (D238): one exchange in each group alone (the client's key pair, the server's share
//! and secret, the client's secret), and a whole TLS 1.3 handshake in memory between a client and a server of the
//! tree's provider, certificate checked, no resumption, as the client's groups are: D60's (P-384 first, which the
//! server takes), X25519 alone, D238's (the hybrid with an X25519 share) and the hybrid alone.

use std::hint::black_box;
use std::sync::Arc;

use compio::rustls::client::Resumption;
use compio::rustls::crypto::ring::kx_group::{SECP256R1, SECP384R1, X25519};
use compio::rustls::crypto::{SharedSecret, SupportedKxGroup};
use compio::rustls::pki_types::ServerName;
use compio::rustls::version::TLS13;
use compio::rustls::{
    ClientConfig, ClientConnection, Connection, NamedGroup, RootCertStore, ServerConfig,
    ServerConnection,
};
use dedens_net::tls::X25519MLKEM768;
use dedens_testkit::certificates::{NAME, certificates, offering};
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
fn exchange_p384() -> (SharedSecret, SharedSecret) {
    exchange(black_box(SECP384R1))
}

#[divan::bench]
fn exchange_x25519mlkem768() -> (SharedSecret, SharedSecret) {
    exchange(black_box(X25519MLKEM768))
}

/// A client offering `groups` and a server of the tree's provider, both of TLS 1.3, the client trusting the server's
/// authority and resuming no session.
fn configs(groups: &[&'static dyn SupportedKxGroup]) -> (Arc<ClientConfig>, Arc<ServerConfig>) {
    let certificates = certificates();
    let mut roots = RootCertStore::empty();
    roots.add(certificates.ca.clone()).expect("a root");
    let mut client = ClientConfig::builder_with_provider(offering(groups))
        .with_protocol_versions(&[&TLS13])
        .expect("TLS 1.3")
        .with_root_certificates(roots)
        .with_no_client_auth();
    client.resumption = Resumption::disabled();
    client.alpn_protocols = vec![b"dot".to_vec()];
    let server = certificates.config(&[&TLS13], b"dot");
    (Arc::new(client), Arc::new(server))
}

/// What `from` has to send, read by `to`.
fn pass(from: &mut Connection, to: &mut Connection) {
    let mut bytes = Vec::new();
    while from.wants_write() {
        from.write_tls(&mut bytes).expect("written");
    }
    let mut rest = bytes.as_slice();
    while !rest.is_empty() {
        to.read_tls(&mut rest).expect("read");
        to.process_new_packets().expect("a valid flight");
    }
}

/// A full handshake between `client` and `server`: the group they agreed on.
fn handshake(client: &Arc<ClientConfig>, server: &Arc<ServerConfig>) -> NamedGroup {
    let name = ServerName::try_from(NAME).expect("a server name");
    let mut client = Connection::from(
        ClientConnection::new(Arc::clone(client), name).expect("a client connection"),
    );
    let mut server =
        Connection::from(ServerConnection::new(Arc::clone(server)).expect("a server connection"));
    while client.is_handshaking() || server.is_handshaking() {
        pass(&mut client, &mut server);
        pass(&mut server, &mut client);
    }
    client
        .negotiated_key_exchange_group()
        .expect("a group")
        .name()
}

/// [`handshake`]s of a client offering `groups`, checked to agree on `expected`.
fn handshakes(
    bencher: Bencher<'_, '_>,
    groups: &[&'static dyn SupportedKxGroup],
    expected: NamedGroup,
) {
    let (client, server) = configs(groups);
    assert_eq!(handshake(&client, &server), expected);
    bencher.bench(|| handshake(black_box(&client), black_box(&server)));
}

#[divan::bench]
fn handshake_p384_first(bencher: Bencher<'_, '_>) {
    handshakes(
        bencher,
        &[SECP384R1, X25519, SECP256R1],
        NamedGroup::secp384r1,
    );
}

#[divan::bench]
fn handshake_x25519(bencher: Bencher<'_, '_>) {
    handshakes(bencher, &[X25519], NamedGroup::X25519);
}

#[divan::bench]
fn handshake_hybrid_first(bencher: Bencher<'_, '_>) {
    handshakes(
        bencher,
        &[X25519MLKEM768, X25519, SECP256R1, SECP384R1],
        NamedGroup::X25519MLKEM768,
    );
}

#[divan::bench]
fn handshake_hybrid_alone(bencher: Bencher<'_, '_>) {
    handshakes(bencher, &[X25519MLKEM768], NamedGroup::X25519MLKEM768);
}
