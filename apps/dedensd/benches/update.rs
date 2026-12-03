//! An UPDATE (RFC 2136) of a zone of about 100 000 records, answered by a `dedensd` over loopback (D216): the reply
//! comes after the new version is made and saved (§3.5) and the reload that serves it has run, so the time of a request
//! is the work of the thread holding the zones: the save (the zone written whole, synced and renamed, the changeset
//! appended to the journal), the reload and the loopback round trip. `update_dedens` of `dedens-bench` is the part of
//! it that makes the version; the difference is the save and the rest, so an upper estimate of the save.
//! Run with `cargo bench -p dedensd --bench update`; numbers go to `docs/benchmarks.md`.

#[path = "../tests/util/server.rs"]
#[expect(dead_code, reason = "the bench uses part of the tests' harness")]
mod server;

use std::fmt::Write as _;
use std::net::UdpSocket;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dedens_proto::rdata::RData;
use dedens_proto::{Class, Message, Opcode, Question, Rcode, Record, RecordType, Ttl};
use dedens_testkit::authoritative::TSIG_KEY;
use dedens_tsig::{Key, sign_request};
use divan::Bencher;
use server::{Server, write_key};

fn main() {
    divan::main();
}

/// Hosts in the zone: three records each, about 100 000 with the apex's.
const HOSTS: u32 = 33_334;

/// The zone file: a SOA, an NS, and `HOSTS` hosts of an A, an AAAA and a TXT record.
fn zone() -> String {
    let mut text = String::from(
        "$ORIGIN example.\n$TTL 3600\n@ IN SOA ns1 hostmaster 1 7200 900 1209600 300\n  NS ns1\nns1 A 192.0.2.53\n",
    );
    for i in 0..HOSTS {
        let [_, _, a, b] = i.to_be_bytes();
        writeln!(
            text,
            "h{i} A 10.0.{a}.{b}\n  AAAA 2001:db8::{i:x}\n  TXT \"host {i}\" \"v=1\""
        )
        .expect("a string");
    }
    text
}

/// The key of the captures (D203): an UPDATE is signed (D216).
fn key() -> Key {
    let algorithm = TSIG_KEY.algorithm.parse().expect("an algorithm");
    Key::from_base64(
        TSIG_KEY.name.parse().expect("a name"),
        algorithm,
        TSIG_KEY.secret,
    )
    .expect("a key")
}

/// An UPDATE of `example.` adding an address to a name of its own, so that each is a change, signed now.
fn update(key: &Key) -> Vec<u8> {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let next = NEXT.fetch_add(1, Ordering::Relaxed);
    let mut message = Message::query(
        1,
        Question::new("example.".parse().expect("a name"), RecordType::SOA),
    );
    message.header.opcode = Opcode::UPDATE;
    message.authority.push(Record::new(
        format!("n{next}.example.").parse().expect("a name"),
        Class::IN,
        Ttl::from_wire(300),
        &RData::A([192, 0, 2, 200].into()),
    ));
    let mut wire = message.to_vec().expect("an update fits");
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("after the epoch")
        .as_secs();
    sign_request(key, &mut wire, now).expect("signed");
    wire
}

/// The time to answer an UPDATE of the zone, the version made, saved in `state_dir` and served.
#[divan::bench(sample_count = 30)]
fn update_dedensd(bencher: Bencher<'_, '_>) {
    let dir = tempfile::tempdir().expect("a directory");
    let file = dir.path().join("example.zone");
    std::fs::write(&file, zone()).expect("the zone written");
    let secret = dir.path().join("tsig.key");
    write_key(&secret, TSIG_KEY.secret);
    let server = Server::configured(|listen| {
        format!(
            "keys:\n  - {{name: {}, algorithm: {}, secret_file: '{}'}}\nlisten: ['{listen}']\nstate_dir: '{}'\npipeline: [zones]\nstages:\n  zones:\n    type: authoritative\n    zones:\n      - {{name: example, file: '{}', update: [{{networks: ['127.0.0.0/8'], key: {}}}]}}\n",
            TSIG_KEY.name,
            TSIG_KEY.algorithm,
            secret.display(),
            dir.path().join("state").display(),
            file.display(),
            TSIG_KEY.name
        )
    });
    let key = key();
    let socket = UdpSocket::bind("127.0.0.1:0").expect("bound");
    socket.connect(server.addr).expect("connected");
    socket
        .set_read_timeout(Some(Duration::from_secs(30)))
        .expect("a timeout");
    let mut reply = [0_u8; 512];
    bencher
        .with_inputs(|| update(&key))
        .bench_local_values(|wire| {
            socket.send(&wire).expect("sent");
            let len = socket.recv(&mut reply).expect("a reply");
            let reply = Message::decode(&reply[..len]).expect("a message").message;
            assert_eq!(reply.rcode(), Rcode::NOERROR);
        });
}
