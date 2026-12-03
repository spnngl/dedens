//! `dedensd`'s NOTIFY (RFC 1996, D217), between two servers on the loopback address: a primary that serves the
//! zone of RFC 1035 §6.1 from its file and notifies its `notify_to` (§4.2), and a secondary of that zone (D215)
//! whose `notify` list permits the primary, which refreshes the zone on the NOTIFY (§3.11) rather than at its SOA
//! refresh, two hours on. The NOTIFY Knot sends (D203) is taken by the secondary as the primary's.

use std::net::{SocketAddr, UdpSocket};
use std::path::Path;
use std::time::{Duration, Instant};

use dedens_proto::{Flags, Message, Opcode, Rcode};
use dedens_testkit::authoritative::{Peer, Recording};

use crate::authoritative::zones;
use crate::util::Server;

/// The serial of the zone of RFC 1035 §6.1, and of its next version.
const SERIAL: u32 = 20;
const NEXT: u32 = 21;

/// A server of `ISI.EDU` from `isi`, transferred to the loopback address, notifying `targets`.
fn primary(listen: &str, isi: &Path, targets: &[SocketAddr]) -> String {
    let targets: Vec<_> = (targets.iter())
        .map(|target| format!("{{address: '{target}'}}"))
        .collect();
    format!(
        "listen: ['{listen}']\npipeline: [zones]\nstages:\n  zones:\n    type: authoritative\n    zones:\n      - {{name: ISI.EDU, file: '{}', transfer: [{{networks: ['127.0.0.0/8']}}], notify_to: [{}]}}\n",
        isi.display(),
        targets.join(", ")
    )
}

/// A server of the secondary zone `zone`, transferred from `primary`, notified from the loopback address, its
/// files in `state`.
fn secondary(listen: &str, zone: &str, primary: SocketAddr, state: &Path) -> String {
    format!(
        "listen: ['{listen}']\nstate_dir: '{}'\npipeline: [zones]\nstages:\n  zones:\n    type: authoritative\n    zones:\n      - {{name: '{zone}', secondary: {{primaries: [{{address: '{primary}'}}]}}, notify: [{{networks: ['127.0.0.0/8']}}]}}\n",
        state.display()
    )
}

/// Writes the next version of the zone at `isi`, its serial [`NEXT`] and a mailbox added.
fn changed(isi: &Path) {
    let text = std::fs::read_to_string(isi).expect("the zone");
    let next = text.replace("20     ; SERIAL", "21     ; SERIAL");
    std::fs::write(isi, next).expect("rewritten");
    let mailboxes = isi.with_file_name("mailboxes.zone");
    let mut text = std::fs::read_to_string(&mailboxes).expect("the mailboxes");
    text.push_str("MOE MB B.ISI.EDU.\n");
    std::fs::write(&mailboxes, text).expect("rewritten");
}

/// The serial and kind of the next transfer `server` logs, within its event wait.
fn transferred(server: &mut Server) -> (u64, String) {
    let event = server.event("secondary zone transferred").expect("logged");
    let fields = &event["fields"];
    let serial = fields["serial"].as_u64().expect("a serial");
    (serial, fields["kind"].as_str().expect("a kind").to_owned())
}

/// RFC 1996 §4.2, §3.11, Done when of D217: the primary reloaded at a new serial notifies the secondary, which
/// asks the primary at once and transfers the changes by IXFR, long before its refresh.
#[test]
fn rfc1996_s4_2_a_reload_on_the_primary_reaches_the_secondary() {
    let (dir, state) = (
        tempfile::tempdir().expect("a directory"),
        tempfile::tempdir().expect("a directory"),
    );
    let (_, isi) = zones(dir.path());
    // Started without targets: the secondary's address is not known yet.
    let mut primary = Server::configured(|listen| primary(listen, &isi, &[]));
    let mut secondary =
        Server::configured(|listen| secondary(listen, "ISI.EDU", primary.addr, state.path()));
    assert_eq!(
        transferred(&mut secondary),
        (SERIAL.into(), "full".to_owned())
    );
    changed(&isi);
    let text = self::primary(&primary.addr.to_string(), &isi, &[secondary.addr]);
    std::fs::write(&primary.config, text).expect("rewritten");
    let start = Instant::now();
    primary.hang_up();
    assert!(primary.event("reloaded").is_some());
    assert_eq!(
        transferred(&mut secondary),
        (NEXT.into(), "incremental".to_owned())
    );
    // NSD's first wait for an answer (D217), well within the zone's refresh of 7200 s.
    assert!(
        start.elapsed() < Duration::from_secs(3),
        "{:?}",
        start.elapsed()
    );
}

/// RFC 1996 §3.11, §4.7: the NOTIFY Knot sends, from an address the `notify` list permits, is answered as NSD
/// answers it and starts a refresh of the zone it names, here `example.`.
#[test]
fn rfc1996_s3_11_knots_notify_starts_a_refresh() {
    let (dir, state) = (
        tempfile::tempdir().expect("a directory"),
        tempfile::tempdir().expect("a directory"),
    );
    let (example, _) = zones(dir.path());
    let transfer = |listen: &str| {
        format!(
            "listen: ['{listen}']\npipeline: [zones]\nstages:\n  zones:\n    type: authoritative\n    zones:\n      - {{name: example, file: '{}', transfer: [{{networks: ['127.0.0.0/8']}}]}}\n",
            example.display()
        )
    };
    let mut primary = Server::configured(transfer);
    let mut secondary =
        Server::configured(|listen| self::secondary(listen, "example", primary.addr, state.path()));
    assert_eq!(
        transferred(&mut secondary),
        (1_081_539_377, "full".to_owned())
    );
    let text = std::fs::read_to_string(&example).expect("the zone");
    std::fs::write(&example, text.replace("1081539377", "1081539378")).expect("rewritten");
    primary.hang_up();
    assert!(primary.event("reloaded").is_some());

    let recording = Recording::read("notify-command");
    let mut packets = recording.messages.iter();
    let request = packets
        .find(|packet| packet.from == Peer::Client)
        .expect("Knot's NOTIFY");
    let nsd = packets
        .find(|packet| packet.from != Peer::Client)
        .expect("NSD's reply");
    let socket = UdpSocket::bind("127.0.0.1:0").expect("bound");
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("a timeout");
    socket
        .send_to(&request.message, secondary.addr)
        .expect("sent");
    let mut buf = [0; 512];
    let len = socket.recv(&mut buf).expect("a reply");
    let reply = Message::decode(&buf[..len]).expect("a message").message;
    let nsd = Message::decode(&nsd.message).expect("a message").message;
    assert_eq!(reply.header.opcode, Opcode::NOTIFY);
    assert_eq!(reply.rcode(), Rcode::NOERROR);
    assert_eq!(
        (reply.header, &reply.questions),
        (nsd.header, &nsd.questions),
        "{reply:?}"
    );
    assert!(reply.header.flags.contains(Flags::AA | Flags::QR));
    assert_eq!(
        transferred(&mut secondary),
        (1_081_539_378, "incremental".to_owned())
    );
}
