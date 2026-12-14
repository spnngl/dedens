# Server

Decisions; the rules and the index are in [`README.md`](README.md).

- D23 (amended by D54) Pipeline: each listener runs an ordered chain of stages; a stage answers, passes the query on, or passes
  it on and sees the response back. Order from the config, not the build (CoreDNS's fixed `plugin.cfg` order
  confuses users). Branching is a router stage (zone, client CIDR, listener, qtype, view), no general graph: a
  query has one response. Declarative matchers compiled at load; scripting costs microseconds against a
  150 ns cache hit. Built-in stages are enum variants behind Cargo features; custom binaries register extra
  stage types (trait objects) on the server library. Stages before the cache are synchronous, without
  allocation or copy of the query. (Not yet: features, router stage; custom stage types are D54 plugins.)
- D24 (narrowed by D44) Configuration: a directory of TOML, YAML or JSON files, one serde model (as D36), merged;
  components named, typed by a `type` key. Errors, not warnings: unknown field, duplicate name, unused component.
  `${VAR}`, `${VAR:-default}` (`$$` escapes), `SECRET[backend.key]`. `dedensd validate` builds the pipeline without
  binding; JSON Schema from the types (schemars); config tests run D36 query files. Reload (SIGHUP, file watch)
  builds the new pipeline, then swaps it (`ArcSwap`); in-flight queries finish on the old one; cache and upstream
  connections survive.
- D41 (amended by D43, D46, D77, D111, D114, D185, D186, D208, D211, D214, D216, D217) Server core (`dedens-server`), sans-IO as D26: `Pipeline::query` takes the query's
  bytes and transport and returns a step: a reply in the caller's buffer, nothing, or a request for an upstream
  server whose response goes back through `Pipeline::receive`; `apps/dedensd` does the I/O. Before the stages the
  core answers what none should see: responses and bytes shorter than a header are dropped; FORMERR to a query it
  cannot read (the header alone, no OPT), that breaks a rule (D9) or has no question; NOTIMP to opcodes other than
  QUERY; BADVERS to EDNS versions above 0; REFUSED to AXFR and IXFR (but for a zone's apex, D214), and when no
  stage answers. With keys, a
  request's TSIG is verified before these, and the replies to a signed request are signed (D211). A reply has the
  client's ID, opcode and question in its case; QR and RA set, RD and CD copied, AA clear, AD only for a query with
  AD or DO (RFC 6840 §5.8); our OPT (1232 bytes, DO copied) only when the query had one (RFC 6891 §6.1.1, §7),
  so a FORMERR to OPT records breaking a rule has ours too: several (§6.1.1), one outside the additional section,
  not owned by the root or with an option running past it (§6.1.2), one with an invalid option (§7); with no OPT
  read, DO is clear and the payload 512.
  Over UDP it fits the client's payload, 512 to 1232 bytes, 512 without EDNS, truncated as D10; over TCP it comes
  whole. The forward stage asks its servers in order, the next on no response, one undecodable or breaking a rule,
  or TC; an Oblivious DoH target is one server, and its proxy's failure or a response that does not open is no
  response (D185). An upstream response is usable only with RCODE NOERROR, NXDOMAIN or YXDOMAIN (RFC 6672 §2.2). Any other
  RCODE — SERVFAIL, REFUSED, NOTIMP, FORMERR, the update codes, and the extended codes from the upstream's own OPT
  (BADVERS, BADCOOKIE, …) — sends the query to the next server (RFC 1035 §7.3). None of them speaks about the
  client's query. After the last, SERVFAIL. Upstream gets the client's question, RD set,
  AD and CD copied, our EDNS with DO and none of the client's options: the client subnet never leaves (privacy),
  cookies are per hop (D27). Rejected: an async stage trait over a mock upstream (sans-IO tests are exact, as D26).
- D42 (amended by D45, D47-D49, D52, D65, D66, D84, D115, D122) `dedensd` I/O around D41: one compio thread per core on Linux, each with its
  own UDP socket and TCP listener on every `listen` address (`SO_REUSEPORT`, the kernel spreading queries), one
  thread elsewhere, where `SO_REUSEPORT` does not spread; IPv6 sockets IPv6-only, so `[::]` and `0.0.0.0` bind
  together. Every socket is bound before any thread starts, so a taken address fails the start. A reply the
  pipeline builds at once goes out from the socket's task; a query for upstream gets a task owning its `Upstream`
  and asks with the thread's `dedens_net::Client`, over the client's transport, with the forward stage's timeout
  and tries (D45). TCP (RFC 7766): queries read in turn, each answered when ready, replies in any order through one
  writer (§6.2.1.1); reading stops after 10 s without a query, the connection closes once pending replies are
  written (§6.2.3). Listeners and upstreams from the configuration (D44). Rejected: one socket shared by all
  threads (contention on one receive queue); a task per query on the cached path (an allocation per hit).
- D43 (amends D41; amended by D45, D46, D77, D96, D114, D124) Cache stage (D22 in D41's pipeline): `Stage::Cache` looks the query up at `now`,
  seconds the caller passes (`dedensd`: since start), so `Pipeline::query` and `Pipeline::receive` take it. A hit
  is the stored bytes patched by `dedens-cache`, then D41's flags (AA clear, RA set, AD as asked, TC kept) and our
  OPT when the query had one; room for the OPT is kept before the lookup, and a stale hit leaves 6 more bytes for
  its EDE option (`Cache::STALE_ROOM`), since freshness is known only after. A miss runs the later stages, and the
  forward stage's usable response is stored under the client's query (its DO and CD bits), then answers as a hit,
  not encoded again (`miss` bench, mx: 1.5 → 1.1 µs), through `Cache::stored`: no use counted for eviction nor in
  the lookup metrics, else every name asked once would look asked twice, defeating S3-FIFO's scan resistance;
  unstored responses (D22) are still the reply, encoded. After the last server fails, the failure is held (RFC 9520
  §3.2); during a hold the reply is SERVFAIL, upstream unasked. Expired data answers while failing
  (`StalePolicy::IfFailing`), and on the client timer (D45): after the last server fails, and during the hold, with
  TTL 30 and EDE 3, or 19 for NXDOMAIN (RFC 8767, RFC 8914 §4.4). A fresh hit under 10% of its TTL is
  `Step::Refresh`: the reply now, then the same upstream query whose response is only stored, ending in
  `Step::Drop`; a failed refresh is not held. `Upstream` owns what it needs (a copy of the query's bytes, read
  again on the way back; stage and server indices), so it outlives the query's buffer, and `Pipeline::receive`
  takes it back. Rejected: reading the query again in `dedensd`'s upstream task (a second cache lookup, a miss
  counted twice, and no way to tell a refresh from a reply).
- D44 (narrows D24; amended by D64-D66, D84, D91, D113, D115, D116, D122) `dedensd` configuration, D24 narrowed for the first server: one YAML file (`--config`), as D36's query
  files; `listen` addresses, `pipeline` (stage names in order), `stages` (name to settings
  under `type`: `cache` with `dedens_cache::Config`'s fields, `forward` with `servers`, `IP` meaning port 53),
  `upstream_ca` (D65).
  `${VAR}` is replaced in the text before YAML reads it; a value spanning lines is refused, as it would add YAML.
  Errors: unknown fields, duplicate names, a stage listed and not defined, defined and not listed, listed twice or
  after a forward stage (which answers every query). `dedensd validate` reads the file and builds the pipeline
  without binding; SIGHUP reloads it (D55). Later, with need: a directory merged, `SECRET[..]`, JSON Schema.
- D45 (amends D42, D43; amended by D77, D115) Upstream patience and the client response timer (RFC 8767 §5), changing D42 and D43: a forward stage
  waits `timeout_ms` per query (default 3000, slow authoritative chains take over 1 s) and sends each server
  `tries` queries (default 2), carried on `Upstream` (`Upstream::patience`). A cache stage's
  `stale_answer_after_ms` (default 1800, the RFC's suggestion; 0 waits for resolution) is the client response
  timer: `dedensd` races it against the upstream exchange, and when it ends first calls `Pipeline::stale`,
  which answers with expired data (`StalePolicy::Always`, TTL 30, EDE 3 or 19) if the cache keeps any. The
  exchange goes on: its response only refreshes the entry, so the next query has it fresh; its failure is held,
  with no second reply. A refresh of a fresh entry (D43) has no timer. Rejected: a stale answer without
  resolution going on (the next query would wait again); a second task per query for the timer (the exchange
  future is polled with a deadline, then awaited).
- D46 (amends D41, D43; amended by D121) Review fixes to D41-D45. A query without RD gets fresh cached data only (RFC 1034 §4.3.1: no recursion;
  RFC 8767 §5: no expired data), else REFUSED with EDE 20 (Not Authoritative, RFC 8914 §4.21); it never goes
  upstream, so it cannot start a hold every client shares. Upstream queries set RD (a refresh started by such a
  query too) and copy the client's AD (RFC 6840 §5.7), so AD can come back. `dedensd` turns the EDNS fallback
  off: a response without OPT would be stored for clients with DO (RFC 3225). A failure of ours
  (`ClientError::is_local`: no randomness, no socket, any socket error but the network or server refusing,
  resetting or unreachable) is `Pipeline::abandon`: SERVFAIL, no next server, no hold. The configuration refuses
  a second cache stage (it would never be filled). A panicking serving thread ends `dedensd` with an error (a task's panic no longer does: D121).
  The client response timer of D45 runs only when the cache keeps expired data for the query
  (`Lookup::Expired`). A cache hit allocates nothing (`benches/server.rs`). The exchange checks a response with
  `Query::read`, and the pipeline decodes it once.
- D47 (amends D42; amended by D64, D90, D91, D113, D186, D238) `dedensd` limits, per thread (RFC 7766 §10, D42 had none): 1024 upstream queries in flight (past them a
  UDP query is dropped, a TCP one answered SERVFAIL), 256 TCP connections (past them a new one is closed at once);
  per connection, 64 queries in flight (reading waits; a bounded channel is the semaphore), 128 KiB of queued
  replies (reading waits), and 10 s for each write of the queued replies (a client that stops reading loses its
  connection; one that reads slower than it asks waits on the 128 KiB). A query waiting upstream holds no reply buffer until a reply is made. A QUIC
  Initial from an address not yet validated is answered with a Retry (RFC 9000 §8.1.2) and takes no connection
  slot, so forged sources cannot fill them; always on, at the cost of a round trip for a first connection (a
  client holding a token from an earlier one skips it). A QUIC connection (DoQ, HTTP/3) is a TCP one in these
  limits: its handshake ends within the idle time in all, as DoT's (the QUIC idle timer alone let a client trickle its
  ClientHello, D238), no new stream within the idle time, none being answered, ends it, pings or not (the idle time
  counted as D84 says), and a reply not written within the write time is given up with its stream reset: a client granting
  no flow control credit keeps the connection and its slot for the write time and then the idle time at most. No per-address cap, for TCP either. Constants for now; configuration with need. Client
  allow and block lists come later (`docs/TODECIDE.md`); per-address caps are the deployment's (D90; UDP is limited per network by D113).
- D48 (amends D42; amended by D123) Several tasks answer on each UDP socket of a thread, so a receive does not wait while one
  answers: one task waited for its reply to go out before receiving again. Four at first; two since D123 queued the
  replies, which no task waits to see sent; one since D123 sends a reply at once: two woke each other through the
  lock on the socket's datagrams at every query, a turn of the runtime more. `just bench-dnsperf` (Linux, io_uring,
  one core, cache hits) measures `dedensd` against a git ref: 1 task about 310k queries/s, 2 about 340k, 4 about
  415k, 8 and 16 no better. A TCP connection's writer writes the replies queued meanwhile together, up to 65535
  bytes: one write a reply held TCP to about 185k queries/s, batches reach about 1.8M (dnsperf pipelines 500
  queries). Copying each reply for the writer costs nothing measurable there (copying it twice did not move the
  numbers), so replies keep their copy and the writer task, which reads on while writing and keeps the replies
  of concurrent queries whole.
- D49 (amends D42) UDP queries arrive in buffers made once per thread (256 of 4240 bytes, 1.04 MiB, compio's buffer pool): on Linux one
  io_uring multishot receive per socket fills them, and the socket's tasks (D48) take turns at its stream
  of datagrams behind a lock, each giving its buffer back before its reply waits to be sent. About 400k →
  480k queries/s (`just bench-dnsperf`); 16 tasks no better. A query of up to 4096 bytes, the most a DNSCrypt packet
  is, is read whole: `io_uring` writes a 16-byte header and the sender's address, 128 bytes (compio asks for a
  `sockaddr_storage`), before the datagram in its buffer, so a buffer is 16 + 128 + 4096 = 4240 bytes. The kernel and
  compio ask no page or alignment (each buffer is an allocation of its own, of any length). A thread holds 256 × 4240 =
  1,085,440 bytes, 36,864 more than the 256 buffers of 4096 that cut a query at 3952 bytes (read as broken, so D100
  padded relayed queries to 3908); the benches show no change (`docs/benchmarks.md`). A longer query is cut short and read as broken; the socket keeps datagrams while
  every buffer is taken. Rejected: a receive asked for each datagram into the task's own 64 KiB buffer (one submission
  and one buffer per receive).
- D50 (amends D27; amended by D108) Upstream UDP queries share a fixed pool of 256 sockets per server and client (`dedens-net::udp`), each opened
  on first use on port 0 and connected, then kept: a query takes one at random and waits for datagrams with its
  ID, which the socket's task receives for every query on it. An off-path attacker guesses the ID and the
  socket: 16 + 8 bits (RFC 5452 §9.2), against about 32 with a socket per query; cookies (RFC 7873) and `0x20`
  stay the way to win more. Matching stays D27's: a datagram goes to each query waiting for its ID (four kept for
  each, D108), and the exchange drops those of another question. A datagram is received whole, up to 65535 bytes, whatever
  size the queries advertised, into one buffer per pool, so per serving thread, as Unbound's `outnet->udp_buff`: a
  socket waits for readiness, holding no buffer, then receives without waiting and hands the bytes over before the
  next await. One buffer per socket held 256 × 64 KiB a thread: the 3-core `miss` run's loaded memory falls 170 →
  105 MiB with transparent huge pages, 103 → 88 without; the readiness wait and the `recv` call per datagram, where
  one `io_uring` receive did both, cost no CPU or latency the runs see (`docs/benchmarks.md`, "One receive buffer
  per pool"). A socket error goes to the queries that sent on
  it, each counting it as a lost try, as does a send refused for an earlier datagram's ICMP error (another send
  error ends the exchange, and the socket is left: the next query on its slot opens another, as a socket connected
  from an address the host lost fails every send, the route of its source gone; audit 4); errors in a row pause the socket's task 10 ms. Forwarding to a second `dedensd` (`just bench-dnsperf HEAD forward`): about 125k → 127k queries/s,
  the upstream on one core being the limit there. Rejected: renewing sockets on a timer (no attack measured
  against a kept port yet); muxing by question too (the exchange checks it).
- D51 (amended by D107, D123, D233) The io_uring of a serving thread runs completion work cooperatively (`COOP_TASKRUN` and `TASKRUN_FLAG`,
  Linux 5.19; `dedensd` serves on `io_uring` from Linux 6.0, older kernels on `poll` with a warning at start, D174): when the thread enters the kernel, instead of interrupting it as a signal does. Forwarding
  (`just bench-dnsperf HEAD forward`): 135k → 158k queries/s; cache hits over UDP and TCP unchanged. Rejected:
  `SINGLE_ISSUER` with `DEFER_TASKRUN` (Linux 6.1), no better (160k); `SQPOLL` (cache hits over UDP 475k → 230k,
  forwarding 155k → 82k). Measured again with D123 (Linux 6.12, six vCPUs, one server core): no better, still
  rejected, and no fallback to write.
- D52 (amends D42; superseded by D63) A TCP query answered after upstream writes its reply into a 65535-byte buffer the thread kept from an
  earlier one (up to 32, 2 MiB), not a new one. The buffer is zeroed first unless `zero_buffers: false` in the
  configuration: no byte of an earlier reply stays in it, should a bug ever send past the reply's length (the
  encoder writes before it reads, so nothing leaks today). Only these spare buffers are: the buffer each UDP
  task and each TCP connection reuse for the replies made at once (cache hits, plugins) keeps earlier replies'
  bytes past the current one's length; whether to zero or drop them is open. Forwarding over TCP (`just bench-dnsperf HEAD forward-tcp`):
  84k zeroing new buffers → 90k-92k reusing them unzeroed; zeroing them again costs part of it (79k-88k against
  87k-90k). Rejected: skipping the zeroing of new buffers (uninitialized memory behind `unsafe`).
- D63 (supersedes D52; amended by D123) A `dedensd` thread makes its TCP replies and its replies after upstream in one 65535-byte
  buffer, allocated at its start, and copies each reply's bytes out to send them: behind its length for TCP, as
  framing already copied it. Making a reply never waits, so the buffer is borrowed only meanwhile and one serves
  every task. Only a reply's bytes leave it, never those of an earlier reply, so there is nothing to zero:
  `zero_buffers`, the spare buffers and each TCP connection's own 65535-byte buffer (16 MiB a thread at 256
  connections) are gone. Each UDP task keeps its 1232-byte buffer for the replies it makes at once: it is owned
  by the send in flight and reused, and only the reply's length is sent. Forwarding over TCP (`just
  bench-dnsperf HEAD forward-tcp`): 230k-270k → 303k-305k queries/s; over UDP and from the cache unchanged.
- D53 (amends D27) Upstream TCP: the connection's writer task writes the queries queued meanwhile together, up to 65535 bytes,
  as D48's writer does for replies: one write and one wake-up of the server for many. Forwarding over TCP
  (`just bench-dnsperf HEAD forward-tcp`): about 87k → 275k queries/s, average latency 5.7 → 1.8 ms.
- D108 (amends D27, D50) Bounds on the client's queues and the evidence of a live server. UDP: a query keeps four
  datagrams with its ID until it reads them, a response and the late ones of its tries, and drops the next; the
  socket's one shared inbox of 64 let a query flooded, or slow to read, take the room of the others: the 65th
  concurrent query on a socket lost its response. TCP: a connection queues 1024 messages for its writer, where a
  server that stopped reading held up to 65536 (4 GiB of 64 KiB queries); the query that finds it full goes on a new
  connection, as one that finds every ID taken (D27), and the full one drains and closes. Only a message with the
  ID of a query sent counts as a response read: frames for IDs nobody waits for neither kept the connection from
  idling nor hid a stalled one (D27), so a server could trickle them and never answer. Not done: freeing the ID
  of a query that stopped waiting (RFC 7766 §6.2.1: no reuse of the ID of a query in flight, which a late response
  may still answer; the 65536 IDs and the stall check bound them); waiting for room in a full queue (it holds an ID, freed on every way to give up).
  Not measured: no Linux bench host here; the changes add no work per message on the TCP read path, and UDP's
  per-query lookup replaces the scan of the shared inbox.
- D54 (amends D23; amended by D64, D110, D118, D120, D128, D208) Plugins (D23's custom stage types, for built-in stages too): `dedens_server::Plugin`, a trait object in
  `Stage::Plugin`, answers a query at once from what it holds, or passes it on; no upstream, no cache entry.
  Plugins live in `dedens-plugins`, configured in `dedensd` under their own `type`; cache and forward stay core
  stages, tied to the upstream steps. An answer is a response code, records already in wire form
  (`dedens_server::Records`, written once after a question for their name, so their compression pointers hold
  in any reply to that name), AA, and an extended error: the reply copies the records after the client's
  question, allocating nothing; records that do not fit are left out with TC (RFC 2181 §9). AA when the plugin
  holds the name's data as local knowledge (RFC 1035 §4.1.1, RFC 9499 §6), clear when it applies a policy.
  Plugins answer queries without RD too: their data is local. Rejected: a stage enum per plugin in the core
  (each plugin would grow `dedens-server`); plugins writing the reply themselves (each would redo D41's flags,
  OPT and sizing). A plugin may also refuse the response of a stage after it (D118). Files are read at start and
  on each reload (D55).
  - `hosts`: lines in the `/etc/hosts` format, inline then from a file; A, AAAA and the PTR of each address to
    its first name, TTL 3600 unless set (as `CoreDNS`); ANY gets one RRset of the name, A then AAAA then PTR
    (RFC 8482 §4.1); a listed name asked another type has no data (RFC 2308 §2.2) unless `fallthrough` passes it on; addresses with a zone (`fe80::1%lo0`) are left out.
    The no data has AA and no SOA, as `tlds`' (D128): the stage holds names, not a zone, so a SOA would be invented,
    and an answer has no authority section to carry it; RFC 2308 §3's SOA binds a server authoritative for a zone.
    The cost (§5): no cache downstream keeps it, so each repeat is a lookup in memory here (and an edit shows at once).
    Rejected (audit 4): a SOA made per name, or one for the root (it would claim a zone's authority for local data).
  - `blocklist`: names, one a line or in the `/etc/hosts` format of published lists, blocking themselves and
    their subdomains; `action` NXDOMAIN (default), NODATA, REFUSED or the unspecified address, each with EDE 15
    Blocked (RFC 8914 §4.16), AA clear. Of hosts lines only those of `0.0.0.0`, `::`, `127.0.0.1`, `::1` count,
    without names of one label or starting with `localhost`: such files open with their host's own entries
    (`127.0.0.1 localhost`, `127.0.0.1 local`), and blocking `local` would block all of mDNS's `.local`. A plain line
    of one label: D56.
    Any class asked (D110). Formats, duplicates and the allowlist in D56.
- D55 (amended by D64, D96, D107, D122, D208) `dedensd` reloads its configuration file on SIGHUP (systemd's `ExecReload=kill -HUP $MAINPID`): the file
  is read and the pipeline built as at start, then swapped in. Each serving thread compares a generation counter
  before each query (one atomic load) and takes the new pipeline under a lock only when it changed (a thread no query reaches takes it when woken by the reload, D107), holding it in
  an `Rc` so a query touches no count shared between threads; a query waiting on upstream ends on the pipeline it
  started on. The cache stage is an `Arc<Cache>` kept while its settings are unchanged, else a new empty one. A
  file that does not read, or a hosts or blocklist file it names, leaves the running pipeline and logs an error;
  `listen` takes a restart (a warning), as does the thread count. Counted in
  `dedensd_reloads_total{result="ok|error"}`. The handler comes from `signal-hook`, installed before the
  server logs that it serves, so no SIGHUP ends the process. Rejected: compio's `signal`, which restores the
  default action between two waits, so a second SIGHUP during a reload would end the process; `arc-swap`,
  whose guards may not be held across an await and whose `Arc` clones share a count between threads. Later:
  watching the file, and upstreams pushed while running (D-Bus, for a systemd-resolved replacement).
- D56 (amended by D118, D120) Blocklist contents. `*.name`, hagezi's format for Blocky, is read as `name`: Blocky's documentation says it
  blocks the name and its subdomains, as any entry here does. A plain line holds one name of two labels at least:
  `com` or `*.com` would block a top-level domain, an error in the server's own configuration and a skipped line in a
  downloaded list, unless the stage says `tlds: true` (D118); hosts lines keep leaving one-label names out (D54). Names are host names,
  not zone-file names, which read nearly anything (`<html>`, `||ads.example^`, URLs) so that an error page passed
  as a list: ASCII letters, digits, `-` and `_` between dots, a label not all digits (no address is a name), an
  optional trailing dot, `*.` only first; no escapes, no root (`.`, `@`). Hosts lines leave out addresses as
  names (StevenBlack's `0.0.0.0 0.0.0.0`) and lines of an address with a zone (`fe80::1%lo0`), of the host's
  own entries. A byte order mark opening a list or hosts file is dropped. An `allow` list
  (entries, file) lets a name through when it or a parent is listed, whichever parent is blocked, as numa and
  Blocky do; looked up only for blocked names. Names listed twice count once, counted in the log. Lines
  from the server's own configuration must all read; downloaded ones (`Origin::Downloaded`) skip lines that do
  not, and the text is refused when it has none or fewer than half read, as an error page served with status
  200 does (numa's rule). Adblock syntax (`||name^`, `@@`) later, with need.
- D57 (amended by D64, D104, D115, D118, D120) `dedensd` downloads blocklist and allowlist `urls` (`https://`, or `http://` for a server of one's own)
  with `ureq` 3, blocking, on the thread that reloads on SIGHUP: off the query path, and one thread so a refresh
  never swaps in a pipeline older than a reload's. Rejected: `cyper`, compio's client (hyper, a 0.10 beta).
  Certificates are checked against the OS trust store (`rustls-platform-verifier`); list hosts are resolved by
  the system resolver, possibly `dedensd` itself, which forwards them. Each list is kept in `downloads.dir`
  (`/var/cache/dedensd`) under the 64-bit FNV-1a hash of its URL, written to a `.part` file then renamed, with
  its `ETag` beside it: a start or reload reads the copies and serves at once (a list not downloaded yet is
  empty), and fetching sends `If-None-Match`, so an unchanged list is neither downloaded nor read again (304).
  An `https://` list is fetched with `https_only`: a redirect cannot take it to `http://`. A text replaces the
  copy only when it reads as a downloaded list (D56), at most 256 MB, within 30 s. Lists are fetched once the
  server serves, on each SIGHUP after its reload, and every `downloads.refresh_minutes` (1440, as numa and
  Pi-hole); a failure keeps the copy and retries after 1 min, doubling up to the interval. A change rebuilds the
  pipeline as a reload does (D55; the cache kept). Counted in
  `dedensd_list_fetches_total{result="changed|unchanged|error"}`. Later, with need: a list swapped alone instead
  of the pipeline, per-list intervals.
- D58 (amended by D110, D120) A blocklist holds a 64-bit `SipHash` of each name (D110 defines the hash: chained from the
  root over the lowercase wire labels) under a key drawn once per process (std's `RandomState`; D120), in a `HashSet<u64>`
  hashing them no further: 8 bytes a name instead of the name and its allocation. Published lists of 2.29M names:
  110 MB resident instead of 240 MB, read in 0.64 s instead of 0.87 s, lookups as fast (`benches/blocklist.rs`;
  the chain of D110 changed the load time, `docs/benchmarks.md`). A false match needs two names of equal hash
  (D110 gives the odds), and the key, unknown outside the process, keeps a client from aiming at one. The cost: names cannot be listed back, so a blocked name under a blocked parent is no longer
  dropped (2% of those lists, 0.4 MB). Rejected: names in one buffer with offsets (~55 MB, exact, more code); a
  sorted `Vec<u64>` (18 MB instead of the set's 37 MB, a binary search per label); a trie or FST (a dependency,
  slower to build).
- D110 (amends D54, D58; amended by D120) The blocklist blocks a name in any class, and finds a name's suffixes in a walk linear in
  its labels (audit L11, P4).
  Class: it looked up IN queries only, so a query of class ANY (QCLASS 255), NONE, CH or HS for a blocked name
  went to the next stage: the list is a policy on names, and the class is no longer read. `Action::Null` answers A
  and AAAA with records of class IN, so only to questions of class IN or ANY; the other classes get no data.
  Rejected: reading ANY and NONE as IN (CH and HS would still go on).
  Walk: each suffix was hashed from scratch, labels² bytes of `SipHash` for a name of 127 labels. The hash of a name is
  now chained from the root, `h = SipHash(parent ‖ length byte and label)` under the same per-`Lists` key (the
  root's `h` is 0), so a name's walk hashes each label once and each suffix's hash is the one reached on the way.
  The key stays: a client chooses the names it asks, and an unkeyed or weak hash (a rolling hash, FNV) lets it
  aim at collisions (D22's reason for keyed hashing). A set also keeps which label counts its names have, a
  `u128`: a lookup hashes no deeper than the longest name of the lists that can still decide, probes only counts
  present, and does not walk a name with fewer labels than the shortest blocked name. Collision odds: a collision
  at a label carries to the names below it, so two names share a hash with a chance of at most 2^-64 per label,
  about one wrong answer in 10^11 queries of a few labels against 2M names (D58 had 10^12). Rejected: a trie of
  reversed labels (D58 rejected a trie: a node per label, 8 bytes a name becomes tens); label offsets alone (the
  hash of each suffix is still computed from its bytes). What stays linear in the labels is finding where each
  label starts, from the front of the wire name; `docs/TODECIDE.md` asks if that is enough. Measures: `docs/benchmarks.md`.
- D87 (amended by D88) Published blocklists live in `docs/blocklists/blocklists.yaml`, as D67's resolvers: a source's facts
  (maintainer, licence, how it is built) and its main lists, each with its URL, what it holds, how often it
  changes and its `format`, measured: names, `*.name` and hosts lines, which `dedensd` reads (D56), adblock rules,
  URLs, and addresses or networks (IP feeds, kept for their information: `dedensd` blocks names, not
  addresses). `apps/dedensd/tests/lists.rs` reads it into typed structs: `cargo test` checks the file
  offline; `just blocklists` (ignored, outside `just check`) downloads each list as `dedensd` does (D57; 120 s,
  3 tries since oisd answers 503 now and then) and checks that most of its lines are of its format, and that a
  list of a format `dedensd` reads reads as a downloaded list. Licences differ: several forbid commercial use or
  redistribution (OpenPhish, Maltrail, Binary Defense), which the file quotes; none is a default of `dedensd`.
  Rejected: list sizes in the file (they change daily; the test prints them).
- D88 (amends D87) The blocklist file is parsed, not read as prose. `updated` is an ISO 8601 duration of weeks
  to seconds (`P1D`, `PT30M`; years and months have no fixed length) or `irregular`. A source has a `status`:
  `active`, `frozen: <date>` (unchanged since that day: 1Hosts, ipanalytics, botvrij), or `retired`, the only one
  with `lists: []`. Its `license` is an SPDX id of a short known set, `custom` or `none`, the quoted `terms`
  going with the last two only; `use` (`free`, `no-resale`, `non-commercial`, `ask`, `unknown`) is our reading of
  the terms, an SPDX licence being `free`. `just blocklists` also checks freshness: a list's date is its
  `Last-Modified`, else, on `raw.githubusercontent.com`, its last commit from GitHub's API (60 requests an hour,
  more with `GITHUB_TOKEN`); an active list older than 3 updates and a day, or a frozen one changed after its
  day, fails, so a list that stops or resumes shows. A list `dedensd` does not read is checked on its first
  MiB, its format being in every line. Dates are parsed by hand in the test, a date crate being a dependency for
  three formats.
- D64 (amends D44, D47, D54, D55, D57; amended by D104, D107, D121) Review fixes to D44, D47, D54, D55 and D57.
  - Limits (D47): a TCP connection bounds the bytes of its queued replies, not their count: reading waits while
    more than 128 KiB wait for the writer, and each write of the queued replies must end within 10 s, else the
    connection closes (a client that stops reading). Not 10 s for the queue to empty: a client that keeps asking
    and reads all it is sent keeps it from emptying, and lost its connection at 10 s of steady load. Replies of upstream queries are queued without
    waiting, so none holds its 65535-byte buffer meanwhile; the worst left is 64 replies of 64 KiB in flight past
    the bound. A TCP query the thread has no upstream slot for gets SERVFAIL (`Pipeline::abandon`) instead of
    closing the connection; a UDP one is still dropped. A UDP receive that fails right after another waits
    100 ms, as `accept` does, instead of spinning.
  - Panics (amended by D121 for tasks and listeners): a serving thread waits on the tasks of its sockets, so one that
    panics (compio catches the panic and keeps it silent) fails the thread, and `dedensd` (D46). The reload thread runs each fetch and each reload
    under `catch_unwind`: a panic is logged and counts as a failure, and later reloads still run.
  - Configuration (D44): a hosts or blocklist stage after a cache stage is refused: the cache, kept across
    reloads (D55), would keep answering a name a reload newly blocks until its TTL ends. `refresh_minutes` above
    a year (527040) is refused. `${VAR}` values with `\r` are refused as those with `\n`; lines whose first
    non-blank character is `#` are comments, left as written.
  - Reloads (D55, D57): a list change rebuilds the pipeline from the configuration text last loaded, not the file,
    which may be half edited; only SIGHUP reads the file, and its lists are fetched at once after.
  - Downloads (D57): an `https://` list is fetched with `https_only`, so a redirect cannot take it to `http://`;
    `http://` URLs stay for a server of one's own. A copy and its `ETag` never disagree: the old tag is removed,
    then the copy and the new tag are each written to a `.part` file, flushed, renamed and the directory flushed;
    the list counts as changed once its copy is renamed, a tag that cannot be written only logged.
- D104 (amends D57, D64; amended by D120, D122, D128) List downloads, from the audit (S4, S15.a, S15.c, L13, L16):
  - Size: `ureq` is built without `gzip` (`default-features = false`, keeping `rustls-no-provider` and `platform-verifier`: D60 gives it ring) and
    asks for `Accept-Encoding: identity` (RFC 9110 §12.5.3: no header would let a server send gzip, which is no
    list). The 256 MiB cap counted the compressed bytes, so a gzip body of that size could inflate about a
    thousandfold in memory. Rejected: keeping gzip and capping the decoded body (`take(MAX + 1)` on the decoder).
    Gzip saves bandwidth only, about 4× on a list; without it a 36 MB list within the 30 s timeout needs about
    10 Mbit/s, and a bounded decoder is code to keep. Revisit if a list server needs it. `ureq`'s limit is
    inclusive since 3.5.2: a body of exactly 256 MiB is saved, one byte more refused.
  - Retry: a pipeline reload that fails after a list was saved is retried. The copy and its `ETag` are saved
    before the reload (D64), so the next fetch is a 304 and nothing else would say the pipeline is behind. The reload
    thread keeps a `pending` flag, set when a fetch changed a list and cleared by a reload that serves (a SIGHUP
    one too, which reads the copies as well); while set, each fetch is followed by a reload, waiting as after a
    failed download: 1 min, doubling up to the refresh interval. A fetch that panics counts as changed too: it may
    have saved a copy, and a reload that finds nothing new is cheap.
  - Logs: a list URL is logged as `scheme://host[:port]path`, parsed as the client parses it (`http::Uri`; a text
    that does not parse shows as `(not a URL)`); credentials, query and fragment may be secrets. A secret in the
    path stays logged. Each `scheme://` token of an error message is redacted the same way, up to the closing quote
    or bracket around it, else to the end of the message: an error may quote a redirect target or a raw `Location`
    header, which can hold spaces. The config error of a mistyped URL is redacted too, and a config error carries
    no YAML snippet (`serde-saphyr`'s `with_snippet` is off), as a snippet could echo the `urls`: line and column
    stay, the field name in the snippet is lost.
  - Files: the `.part` file is created exclusively (`create_new`, by `tempfile`) in the copy's directory, named by
    the copy's file name, a dot and a random part, mode `0o666` less the umask as any new file (a privilege drop,
    S5, would make copies of 0600 unreadable), and removed on failure; the rename stays atomic. The old name, the
    copy's plus `.part`, was predictable, and `File::create` followed a symlink left there. Once at start, before
    the first fetch, the reload thread removes the `.part` files of the copies and tags of the configured URLs that
    a killed process left, the old name included; those of a URL since removed stay.
  - Concurrency: the lists are fetched four at a time, on named scoped threads, no `unsafe`. Four, as the lists in
    memory at once stay within 4 × 256 MiB. One slow server delays the lists queued behind it, no longer all of
    them. A SIGHUP still waits for the fetch in progress, up to ⌈n/4⌉ × 30 s for n lists; SIGHUPs queued meanwhile
    are drained after the reload, as each asks for what it did. A download that panics is caught per URL, logged
    with the redacted URL and counted as an error, and its worker goes on. The configuration keeps each URL once
    (`urls` of `Downloads`): two downloads of one URL would save one copy at once.
  - No draining on SIGTERM, by design: an in-flight download is dropped with the process, and its saved copy and
    `ETag` stay consistent as both are replaced atomically (D64).
- D65 (amends D42, D44; amended by D84, D185) Each upstream server of a forward stage has its own transport, written as in the CLI (D60,
  D61): `IP[:PORT]` over the client's (UDP for a query over UDP, TCP for one over a connection), `tls://` over TLS
  and `quic://` over QUIC, port 853 unless set, `#NAME` for the name the certificate must hold, else the address
  (RFC 8310 §8.1). An address only: a host name would need resolving before `dedensd` can resolve. One stage
  can mix transports, the first server over TLS and the next plain. Upstream certificates are checked against
  the OS trust store, or the PEM file of a top-level `upstream_ca`, which a reload cannot change (each thread's
  `dedens_net::Client` holds it; changing it logs that it takes a restart), and checks an Oblivious DoH proxy and
  target alike (D185). `dedens-server` only carries the
  transport and name (`Server`, `Via`), staying sans-IO. Rejected: transport settings per stage (`transport:
  tls`, `tls_name`), which cannot mix servers.
- D66 (amends D42, D44; amended by D115, D122) `dedensd` answers over TLS (RFC 7858) and QUIC (RFC 9250) on `listen` addresses behind
  `tls://` and `quic://`, port 853 unless set; with a top-level `tls: {certificate, key}` of PEM files, required
  with such an address and refused without one. A reload reads the files again and the next handshakes present
  the new certificate (`dedens_net::tls::Presented`, a rustls certificate resolver); a bad file fails the reload, one
  over 1 MiB too (as `upstream_ca`'s), the error naming it.
  rustls with ring, ALPN `dot` or `doq` alone, TLS 1.3 alone over QUIC, no 0-RTT (RFC 9250 §4.5). Over TLS a
  connection is a TCP one (D47's limits, its handshake within the idle time), its halves polled as the client's
  (D60). Over QUIC each query is alone on a stream the client opens, read to its end: a stream that is not one
  query behind its length, a Message ID other than 0, or an edns-tcp-keepalive option closes the connection with
  `DOQ_PROTOCOL_ERROR` (§4.3.3); a stream left with no reply (a query the pipeline drops, one not read whole, one
  the client reset) is reset with `DOQ_INTERNAL_ERROR`, never finished empty (§4.3.1, §4.3.2); a connection
  holds 64 streams at once and counts as a TCP one against the thread's connections; each thread's QUIC socket
  takes `SO_REUSEPORT`, so a client changing address may land on another thread and lose its connection. Replies to padded queries are padded (D60).
- D84 (amends D42, D44, D65; completes D82, D83; amended by D94) `dedensd` serves DNS over HTTPS on HTTP/3 (RFC 8484, RFC 9114) and
  forwards to DoH upstreams. A `listen` address `https://ADDR[:PORT][/PATH]` (port 443, path `/dns-query`; a path
  with a query, a fragment or a template expression is refused) takes UDP, as `quic://` does: the certificate of
  `tls` (D66) is required with it, ALPN `h3`, TLS 1.3 alone, no 0-RTT, the connection counted against the thread's
  TCP ones, idle time and write time D47's (no new request within the idle time, none being answered, ends it, pings or not; the idle time counts from the later of the last request taken and the last reply sent, decided by the owner: counted from the request alone, a reply 5 s late left the connection 5 s of idle time, and one that came as the idle time ran out a whole idle time more; DoQ's streams likewise, 2026-11-20: counted from the last stream alone, a stream opened past it while a slower query was being answered was never taken), 64 request streams and 16 unidirectional ones (control and QPACK, D83) at once, the
  connection set up and each request read within that idle time. A request goes through D82's `server_request`,
  then the pipeline as any query (over `Transport::Https`: padding as D60 says); a request for another path is 404
  whatever its method, a query the pipeline drops is 400 (RFC 8484 §4.2.1: the status says the request is bad,
  not the DNS answer), the other statuses are D82's. The reply is D82's `server_response`: `cache-control` for a
  GET only. Stats (D30): `dedensd_doh_queries_total{method, status}`, the method `get`, `post` or `other` and the
  status one of those above or `other`, so labels stay few. An upstream `https://IP[:PORT][/PATH][#NAME]`
  (`Via::Https`, port 443, path `/dns-query`) is asked over D83's connection by GET, whatever transport the
  client came over; `#NAME` is the certificate name (D65) and the authority of the URL, else the address is. An
  address only, as D65: a host name would need resolving first (docs/TODECIDE.md). Rejected: HTTP/2 or
  HTTP/1.1 listeners (step 23), and `Listen` matching the request's authority, which the path alone serves.
  Checked against an independent client, aioquic 1.7.1 (2026-11-01, two listeners with a test CA, forwarding to
  8.8.8.8): GET with `dns=` and POST are 200 with `application/dns-message`; `cache-control: max-age=300` on a
  GET of an answer (its TTL), `max-age=1800` on a GET of a no data (the SOA's TTL and MINIMUM), none on a POST; the
  ID is echoed; 415 for a POST of another or no content type, and a content type in other case with a parameter is
  accepted; 400 for garbage or no body, a missing, malformed, padded (RFC 8484 §6 forbids the padding) or
  non-DNS `dns`; 404 for another path, also `/.well-known/odohconfigs` without `odoh`, and for the other listener's
  path; 405 for PUT and DELETE; 413 for a 70000-byte POST. A request the pipeline cannot parse as a query (a wrong
  label length) is 200 with FORMERR (§4.2.1).
- D90 (amends D47, D77; superseded by D113 for UDP and DoC: kept for TCP, TLS, QUIC and HTTPS; amended by D91) Rate limits per client address are the deployment's: nftables `hashlimit` or `dnsdist` in
  front of `dedensd` limits queries and connections per address, for UDP, DoQ and DoT alike (a general reverse
  proxy such as nginx `stream` does TCP only, and a proxy hides the client's address unless PROXY protocol or the
  like carries it). `dedensd` keeps what only it can weigh: the validation cost of one query (256 units) and the
  allowance all queries draw on (D77), and the per-thread connection cap (D47). No per-address query limit and no
  per-address connection cap in `dedensd`. RRL (response rate limiting, a defence against reflection) belongs to
  the authoritative phase, where the server answers from its own data; a stub or forwarder has nothing to
  amplify. The client's address enters the pipeline only for the allow and block lists (`docs/TODECIDE.md`).
- D113 (supersedes D90 for UDP and DoC; amends D44, D47, D91, D105; audit S1; amended by D136) `dedensd` limits the rate
  of responses over UDP and DoC per client network, and gives Server Cookies that exempt a client from the limit.
  D90 left both to the deployment on the ground that a forwarder has nothing to amplify; a cache hit answers a
  ~40-byte query with up to 1232 bytes (a 1.2 kB TXT, `benches/server.rs`), to a source address anyone can forge, so a daemon safe by default
  cannot leave the limit to a firewall it may not have. Decided by the user. TCP, TLS, QUIC and HTTPS stay as D90 says:
  the handshake proves the address (QUIC answers Initial with Retry, D47) and a per-address cap stays the deployment's.
  The settings are `rrl` and `cookies` in `apps/dedensd/src/config/limits.rs`, the code `rrl.rs` and `cookie.rs` of
  `dedens-server`; both are on by default.
  - What is limited. A UDP query, before any check but the access lists, so a FORMERR is limited too; a REFUSED of the
    access lists (D91) as well, since the default lists refuse every Internet source and that REFUSED is as spoofable
    as an answer, and past the limit it is dropped, never truncated. A response (QR set) or a header-less datagram is
    dropped before, so forged responses spend no bucket. DoC is limited too: unprotected CoAP over UDP is as spoofable,
    and D105 left the rate of a source to this step. A DoC discovery or DNS query counts; an error does not (it is no
    larger than its request), nor a request for a later block (no body, Block2 number over 0): it follows a query that
    counted and D105 bounds it. CoAP has no TC, so a limited DoC request gets nothing, slip or not.
  - Not limited: connection-oriented transports, as above; sources in `rrl.exempt` (default loopback, which cannot be
    forged from outside; a proxy or a monitor on another address goes in the list, as BIND's `exempt-clients`); a query
    with a valid Server Cookie, which proves the address.
  - Limit. Token bucket per client network, `/24` IPv4 and `/56` IPv6 (BIND `ipv4-prefix-length` and
    `ipv6-prefix-length`, `doc/arm/reference.rst`; Knot's levels, `src/knot/modules/rrl/functions.c`); IPv4-mapped
    IPv6 counts as IPv4 (D91). Every query counts whatever the name: Unbound's `ip-ratelimit` does too, and BIND's
    `responses-per-second` counts identical responses, which its documentation warns hurts recursive servers.
    Defaults, Knot's (`rate-limit` 50 and `instant-limit` 125 per address, `rrl.c`) times its multipliers for those
    prefixes (32 for `/24`, 3 for `/56`, `functions.c`): IPv4 1600 a second, burst 4000; IPv6 150, burst 375. A burst
    left out is 2.5 times the rate; one below the rate is refused at read (the bucket would never fill). BIND and
    Unbound ship it off; here it is on, because this one protects others. A network sending more than 1600 queries a
    second gets slips and falls back to TCP or a cookie: raise `rrl.ipv4.rate`, or turn it off.
  - Slip (BIND `slip`, Knot `slip`). Of the queries over the limit, one in `slip` is answered, the rest dropped. Default
    2 (BIND's; Knot's is 1), 0 to 10. A deterministic count per bucket, not Knot's random roll, so tests are exact. The
    answer is an empty reply with TC=1 (RFC 1035 §4.2.1, never larger than the query), or, for a query with a Client
    Cookie, BADCOOKIE with a fresh Server Cookie (BIND's rule; RFC 7873 §5.2.3): a real client retries with the cookie
    and is no longer limited. A slip is never larger than its query plus the 16 bytes of the Server Cookie (a test
    asserts it): at most 1.4 times a 40-byte query, 0.7 averaged over slip 2, where a hit gives up to 30 times.
  - Table. A fixed array of `table_size` (default 65536, 512 KiB) `AtomicU64` buckets, indexed by a keyed hash of the
    network (SipHash-1-3 under a key random to the process, as D22 and D58: an attacker cannot aim at a bucket; a
    simulation passes a fixed one, `with_key`, D133). Memory never grows, whatever
    sources are spoofed (BIND bounds its table, `max-table-size` 20000; Knot's is fixed, `table-size`). Networks sharing a
    slot share a bucket, so a flood from many networks can limit an innocent one at about `table_size` times the rate in
    all. Rejected: a map with eviction (the flood chooses what stays), a lock per bucket (a CAS loop on one word needs
    none and no `unsafe`), key tags (the table would hold more than a word per bucket). A reload keeps the `RateLimit`,
    table and all, while its settings are unchanged: a new one would hand every source a full bucket.
  - Cookies (RFC 7873 §5.2, RFC 9018). A query with a COOKIE option gets a fresh Server Cookie in its reply, on every
    transport, after its own cookie is checked: version 1, SipHash-2-4 (`siphasher`) of the Client Cookie, version,
    reserved bytes, timestamp and client address, so servers of other makes sharing the secret accept it (§4.4;
    Appendix A.1-A.4 are the tests of `tests/access.rs`). Valid is version 1, 16 bytes, from at most an hour ago and
    five minutes ahead (§4.3), hash matching one of the secrets; reserved bytes are hashed as received (§4.2). Only the
    first COOKIE option of a request counts (RFC 7873 §5.2; `Options` in `dedens-proto` skips the others). A cookie is
    not forwarded upstream.
  - Invalid Server Cookie: answered normally, with a fresh cookie, as a Client Cookie alone (RFC 7873 §5.2.4, §5.2.3
    option 3), not BADCOOKIE: a stub whose cookie went stale (restart, secret change, anycast skew) would get no
    answer without a retry, and BIND does the same by default (`require-server-cookie no`). The cookie only buys the
    exemption from the limit. A bad length stays FORMERR (§5.2.2), with no cookie; a query breaking another rule is
    FORMERR with its well-formed cookie answered, Client Cookie and fresh Server Cookie (§5.2.2 drops only a
    malformed COOKIE option; decided by the user, audit 4). A cookie and no question is a request for a cookie
    (§5.4): NOERROR with it, BADCOOKIE if the Server Cookie sent was invalid.
  - Secrets (RFC 9018 §5). `cookies.secret` (32 hexadecimal digits, quoted in YAML, `${VAR}` keeps it out of the file)
    and `cookies.accept` (others accepted) roll as §5 says for anycast: stage 1 secret OLD, accept NEW; stage 2 secret
    NEW, accept OLD; stage 3 secret NEW. Without them, one random secret is drawn at the first read of the
    configuration and kept for the process, so a reload keeps cookies good and a restart makes them invalid once.
    Rejected: a master from which a secret per day is derived (a rotation by itself): a secret that
    changes at restart or by configuration gives no less (a cookie's timestamp bounds its life to an hour) and the
    code is twice as long. `accept` without `secret` is an error. `Secret` is zeroed on drop and prints nothing.
  - Counted: `dedensd_rrl_limited_total{action=slip|drop}` (CoAP counts under `drop`) and
    `dedensd_cookies_total{outcome=none|client_only|invalid|valid}`.
  - Cost (`benches/rrl.rs`, `docs/benchmarks.md`): about 11-20 ns on a cache hit for the limit, 50-60 ns more for a
    cookie; a limited query costs half a hit. A query reads the clock once, when it first needs it, for the check of
    its cookie and the one made for its reply (`cookie::Reading`; twice for a valid cookie before audit 4, about
    13 ns).
  - Not done: the limit counts queries, not responses by name; cookies are not required (`require-server-cookie`); a
    Server Cookie is made anew for each reply, not kept until half an hour old (§4.3 SHOULD only).
- D93 (amends D77; amended by D124) An answer a validating stage proved insecure is cached a day at most, as keys are (D86), not for
  `max_ttl`'s 7 days (2 since D124): a zone that turns secure gets AD on its answers within a day, as its keys do. The cap is
  `dedens_cache::Config::max_insecure_ttl`, applied by `Response::build` to what `Checked::Insecure` stores, on top
  of `max_ttl` and `max_negative_ttl` (a negative answer is under three hours anyway); `Unchecked` and `Secure`
  keep `max_ttl`, so a secure answer, which the signatures bound, is not shortened. Serve-stale and prefetch see
  the capped TTL as any other. The CD copy of a bogus response is stored `Insecure` and so under the cap too, within
  `bogus_ttl`. The setting is an `Option<u32>`, not a `u32` defaulting to 86400 beside a refusal above `max_ttl`:
  that pair would refuse every configuration with a `max_ttl` under a day that does not also lower the new key
  (`max_ttl: 3600` is a configuration the tests read). `None`, the default, is a day or `max_ttl` if less
  (`Config::insecure_ttl`); a value is refused as `ConfigError::InsecureTtl` when 0 (a response kept for no time) or
  above `max_ttl`. Rejected: capping in `dedens-server`
  (the cache owns every stored TTL); a TTL for secure answers too (nothing asks for it). Tests:
  `dedens-cache/tests/checked.rs`, the configuration tests of `apps/dedensd/src/config/`.
- D124 (amends D22, D43, D77, D93) The cache keeps a response at least `min_ttl` (default 60 s) and at most `max_ttl`
  (default 2 days, was 7), so that a flood of short-TTL names is not asked upstream again and again, and stale data is
  bounded by two days (audit step 23, Unbound's `cache-min-ttl`). `Response::build` raises the smallest TTL of the
  response to `min_ttl` before the caps (`max_ttl`, `max_negative_ttl`, the insecure cap, `bogus_ttl`): the raised
  lifetime is the one stored, so a hit serves TTLs counting down from it (D22: every record gets the entry's
  remaining lifetime, so a record of 3 hours beside one of 10 s is served with the entry's lifetime, as before), and
  prefetch (D43's tenth of the lifetime), serve-stale and the failure hold start from it with no code of theirs. The
  hit path is unchanged, so no bench. Negative answers are raised too (RFC 2308 §5), within `max_negative_ttl`.
  A smallest TTL of 0 is not raised: the answer stays uncached (`NotCached::ZeroTtl`, RFC 1035 §3.2.1, RFC 2181 §8).
  `min_ttl: 0` turns it off. Refused as `ConfigError::MinTtl` above the least of `max_ttl`, `max_negative_ttl` and the
  insecure cap, which would otherwise cut the stored TTL under it.
  - DNSSEC: RFC 4035 §5.3.3 bounds a validated TTL by the signatures' expiration. The cache does not see it: the
    validator has already lowered the TTLs of the message to the verdict's (D77), and a TTL it lowered for the
    expiration reads like any short one. So a `Checked::Secure` answer is **not raised**: it keeps the validator's
    TTL, and a flood of short secure answers is not absorbed (open: `docs/TODECIDE.md`). `Unchecked` and `Insecure`
    are raised (`Insecure` within its cap, D93); a bogus response keeps `bogus_ttl`, the least of the caps. An insecure
    answer's TTL may have been lowered by the validator for the keys it walked (D86): the minimum can keep it up to
    `min_ttl` past that.
  - RFC deviation: the zone's TTL says how long a record may be reused (RFC 1035 §3.2.1, RFC 2181 §8, RFC 2308 §5);
    a TTL below `min_ttl` is raised, and clients see the raised one. An owner who shortens a TTL to move traffic waits
    up to `min_ttl` longer. Hence 60 s, and 0 to turn it off.
  - Rejected: raising TTL 0 (it forbids caching, and the 0 of an SOA is a zone saying so for a negative answer); a
    separate minimum for negative answers (Unbound's `cache-min-negttl`; one setting until a deployment asks);
    raising only the lifetime and serving the zone's TTLs (clients would re-ask at once: the flood stays); bounding
    `Secure` by a guess of the expiration (a validator change, TODECIDE).
  - Tests: `dedens-cache/tests/{rfc,cache,checked}.rs` on the captured responses of `dedens-proto`, the
    configuration tests of `apps/dedensd/src/config/`. Tests that count the zone's seconds set `min_ttl: 0`.
- D94 (amends D79, D84, D91; amended by D117) `dedensd` is an Oblivious DoH proxy too (RFC 9230 §4, `odoh` feature): `odoh: {proxy: {targets:
  [HOST[:PORT]], timeout_ms}}` makes each `https://` listener forward the requests that name a target. `targets` is
  required and not empty, a port is 443 unless given; a name is read strictly (UTS 46 with STD3 rules and the label
  and 253-byte limits, as A-labels in lower case, one trailing dot dropped) and a name or port that does not read is
  refused at start; targets are kept sorted and without duplicates. `timeout_ms` (default 5000) bounds a forward: the
  name's resolution, the connection and the response together. A restart applies a change (D79: `odoh` is fixed at
  start). No proxy section, no proxy.
  - Routing: at the listener's path, a request whose query has `targethost` or `targetpath` is the proxy's; any other
    is the target's (D79) or plain DoH's, as before. The query form of §4.1's template is the one served
    (`/dns-query?targethost=H&targetpath=P`, percent-decoded, `+` kept): the path form `/{targethost}/{targetpath}`
    would need a listener path with expressions, which D84 refuses and which would shadow the paths of a DNS
    server. A proxy's request is a POST of the media type with a body (405 with `Allow: POST` (RFC 9110 §15.5.6), 415,
    400, 413 as D79's target), each variable once, `targethost` a `HOST[:PORT]`, `targetpath` an absolute path of
    the characters RFC 3986 allows in a path and a query once decoded (a decoded `é` or DEL is not re-encoded: 400);
    else 400 (§4.1). The body is the same bytes both ways: the proxy never opens it.
  - Policy (§11.2): only listed targets (403 `http_request_denied` with `details`, as §4.1 words it, also for a port
    not listed: the non-standard ports §4.1 allows refusing), and only for the clients D91's access lists allow: one
    they deny, with either action, gets the same 403 and error with `details="client not allowed"` before any
    resolution, counted in `dedensd_access_denied_total{action}` (D91); RFC 9209 §2.3.17 says the intermediary
    rejected the request by its policy and forwarded nothing, which is this, so no token of its own. A `drop`
    client mostly never gets this far: its connection is ignored or closed at accept. A listed IP literal is forwarded as written (the tests'
    loopback target). A name is resolved by the system resolver (D83's client does too: `getaddrinfo` through compio)
    rather than the pipeline, which may block or rewrite it; so a host whose system resolver is `dedensd` itself
    sends the lookup through the pipeline and back, and waits for the forward's time. The first address that is global
    (not in the IANA special-purpose registries, RFC 6890, nor multicast; IPv6 outside 2000::/3, 6to4, documentation;
    mapped and NAT64 addresses judged by the IPv4 inside; the whole of 192.0.0.0/24, which includes 192.0.0.9 and
    192.0.0.10, and 192.88.99.0/24 on purpose) is used, and a name with none is 502 `destination_ip_prohibited`: a
    listed name that points inside the network is not an open door to it. The address a name was checked as is kept
    60 s per thread, so a forward within that time, and any on a connection that is still up, does no lookup.
  - Forward: a new POST to `https://targethost/targetpath` over HTTP/3 through `Http3Pool` (D83), one connection per
    address and name kept 30 s idle and shared by requests (§11.2 recommends it: a connection of a client's own would
    let the target link its queries), checked against `upstream_ca` or the system (D65). The request is built, not
    copied: media type as content type and accept, `content-length`, no `Forwarded`, `Via`, cookie or other header of
    the client (§4.5; the pool adds none), no address. Forwards have their own limit, 256 in flight per thread,
    apart from the resolver's upstream queries (D47), so a target that does not answer cannot starve resolution: one
    more is 503 `connection_limit_reached`. No redirect is followed.
  - Response: the target's status and body, its content type only (a `Location` would send the client to the target
    directly), `Cache-Control: no-cache, no-store` (§4.1) and `Proxy-Status: dedensd; received-status=N` (§4.3; RFC
    9209 §2.1.4). A success of the target with another content type than the media type is 502 `http_protocol_error`
    (§4.3 gives the client no other reading). The client's `proxy_error` (D79) reads only `error`, so a target's 401
    stays the target's and leads to the refetch. A failure is a response of its own with `Proxy-Status: dedensd;
    error=TOKEN` (RFC 9209 §2.1.1, and `details` on a 403) and no body: 400 `http_request_error`; 403
    `http_request_denied`; 502 `dns_error`, `dns_timeout` (§4.1 says 502 for it where RFC 9209 says 504),
    `destination_ip_prohibited`, `connection_refused` (the QUIC `CONNECTION_REFUSED`), `tls_protocol_error` (any TLS
    alert of the handshake, a certificate not trusted included: no finer `tls_certificate_error`),
    `connection_terminated`, `http_protocol_error`, `http_response_body_size` (RFC 9209 §2.3.21); 503
    `connection_limit_reached`; 504 `connection_timeout` while the connection is not up and `http_response_timeout`
    (§2.3.26) once the request is out; 500 `proxy_internal_error`. They live in `dedens_net::odoh::proxy` (`route`,
    `forward_request`, `forwarded`, `failure`, `rejection`, `ProxyError`) over `http` types, tested without a socket,
    as D79's functions, and fuzzed with `read_odoh_http`; the `dedensd` part (`apps/dedensd/src/odoh/proxy.rs`)
    resolves, checks and sends.
  - Privacy: no log line at info or below tells a client address and a target together; a failure logs its `error`
    token at debug, with neither. Stats: `dedensd_odoh_proxied_total{status}`, the status one of those above or
    `other`. No rate limit per client on the forwards: the deployment's (D90; D113 limits UDP only; the target's decapsulations are D117's). The pool keeps
    a slot per address a listed name resolved to (`docs/TODECIDE.md`).
  - Tests: `apps/dedensd/tests/odoh.rs` (a real `dedensd` as proxy to a real one, or to a test HTTP/3 server that
    records what it sees: the client's query answered, the proxy answering as a target too, the target's 200 and its
    401 returned with their `received-status`, never cached, two forwards on one connection and no header of the
    client at the target, each of the statuses above with its `Proxy-Status` except `dns_timeout`, which no test can
    make without a resolver that hangs, and the ones for which no port is free to be silent: refused by a QUIC
    server, silent by a UDP socket nobody reads, a target that connects and never answers, untrusted by another
    authority), unit tests of the routing, the target syntax and the address classes.
  - Checked live (2026-11-01): the brief's command needs a proxy certificate a public store trusts, and `dedens` has
    one trust for both hops (`--tls-ca` replaces the store for the target too: `docs/TODECIDE.md`), so a local
    `dedensd` listened on `https://0.0.0.0` (an unprivileged process cannot bind UDP 443 on one address here) with
    a certificate of a throwaway authority and the targets listed, and `dedens --tls-ca CA
    +odoh-proxy=https://127.0.0.1/dns-query +odoh-config=FILE @https://TARGET/PATH example.com A`, the
    configurations fetched with `curl` and pinned, answered NOERROR over ODoH (HTTP/3 200) from
    `odoh.cloudflare-dns.com`, `odoh.crypto.sx` and `doh.tiar.app` (path `/odoh`). `odoh.cloudflare-dns.com:8443`, not
    listed, was 403: the CLI exits 10 with "the proxy answered HTTP status 403". Not checked live: a client other than
    ours against this proxy, `dns_timeout`, a host with one IP family only.

- D91 (amends D44, D47, D90; amended by D94, D113, D208) Client access lists: `dedensd` answers the networks it is told to, so it is no open
  resolver (RFC 5358 §4). The client's address enters `Pipeline::query` with the transport, from every listener
  (UDP, TCP, TLS, QUIC, DoH, DoC, and ODoH where `dedensd` is the target, the proxy's address being the client's
  there), an IPv4-mapped IPv6 address read as its IPv4 one. A `Pipeline` holds an optional `Access`: the library
  and its tests, benches and fuzz targets build none and answer everyone; `dedensd` always builds one, so a reload
  (D55), which rebuilds the pipeline, changes the lists with it. Top-level `access: {allow: [networks], deny:
  [networks], action: refuse|drop}`, `refuse` by default. The longest network holding the address decides, `deny`
  wins a tie, an address in no network is denied. Unset `access` is the loopback (`127.0.0.0/8`, `::1/128`),
  RFC 1918, RFC 4193 (`fc00::/7`) and link-local (`169.254.0.0/16`, `fe80::/10`) networks allowed, so a fresh
  install on a public address answers nobody; `dedensd` warns at start for each listen address outside them. A
  network is `ADDRESS/LENGTH`; the config is refused for text that is none, for bits past the length
  (`192.0.2.1/24`, the error names `192.0.2.0/24`), for an IPv4-mapped IPv6 network (`::ffff:10.0.0.0/104`, the
  error names `10.0.0.0/8`, since clients are read as IPv4), for an IPv6 network that starts in
  `::ffff:0:0/96` and is shorter than /96 (`::ffff:0:0/95`; `::/0` stays valid and holds IPv6 clients only) and for
  an unknown action. A denied query is answered before any stage, from the query in place: `refuse` writes REFUSED
  with EDE 18 (Prohibited, RFC 8914 §4.19) carrying the query's ID and question with `Client::answer`, with no
  `Message` and no allocation (FORMERR's rule: a response, or under 12 bytes, gets nothing; a query with no
  readable question gets the `Client::reply` fallback), `drop` sends nothing. Over DoH a refused query is still 200
  with the REFUSED message (RFC 8484 §4.2.1); a dropped one gets no connection (below), or, on a connection a
  reload found open, 400 without a message, as any query the pipeline does not answer. `Pipeline::drops(from)`
  tells a denial that sends nothing from a protocol drop, and `Pipeline::denial(from)` is the verdict alone,
  uncounted. The transports use them:
  - `drop`: TCP and TLS close the connection at accept, before a connection slot (D47) and the handshake; QUIC
    calls `Incoming::ignore`, before Retry and a slot, so a forged source gets nothing; DoC sends nothing, not
    the 4.00 a protocol drop gets (RFC 9953 §4.3.1).
  - `refuse`: the connection is accepted and every query on it is answered REFUSED, so a denied client costs a
    slot and a handshake. Accepted, because a client that is told it is refused does not retry, and checking
    before the handshake would be `drop` in effect; the deployment's firewall (D90) is what keeps denied clients
    off the slots.
  - ODoH proxy (D94): a request to forward is served only to a client the lists allow, whatever the action
    (`Pipeline::denies`, which counts); a client they drop is closed at accept, as for any request, and on a
    connection a reload found open, or one they refuse, the answer is 403 and nothing goes to the target.
  - DoC Block2 follow-ups (RFC 7959) are served from the kept response only to a client the lists still allow,
    so a reload takes effect on a transfer under way; a confirmable request the duplicate filter replays a reply to
    is not checked, as the filter keeps it for the exchange lifetime only. `breaks_doq` runs before the check: breaking DoQ ends the connection and
    answers nothing, so a denied client gains nothing.

  Warnings: at start and at each reload that succeeds, `dedensd` warns for each listen address outside the local
  networks when `access` is unset, and when `access` is set with an empty `allow` (it answers nobody). Stats
  (D30): `dedensd_access_denied_total{action}`, counted in `dedens-server` behind its `metrics` feature, where the
  verdict is made. The lookup is a longest-prefix tree, never a scanned list: `prefix-trie` 0.10 (`JointPrefixMap`
  over `ipnet::IpNet`; MIT OR Apache-2.0, in `deny.toml`'s list; updated July 2026, 19M downloads in 90 days)
  over `ip_network_table` 0.2 (BSD-2-Clause, which `deny.toml` does not allow; last release in 2021; a forked
  treebitmap underneath). It pulls `array-const-fn-init` (a proc-macro, with the legacy licence `MIT/Apache-2.0`,
  read as either), `either`, `num-traits` and `smallvec`. Cost in `docs/benchmarks.md`: a verdict is 1.4-24 ns in a
  table of 10 000 networks, a denied query 42 ns with no allocation (161 ns and two allocations when built from a
  `Message`). Not here: blocking by answer address (`docs/TODECIDE.md`).
- D107 (amends D51, D55, D64; amended by D122, D147, D174) Runtime fixes of audit step 04.
  - QUIC datagrams (RFC 9221 §3): both the server (`endpoint`) and `Dialer` set `datagram_receive_buffer_size(None)`.
    quinn's default of 1.25 MB made both advertise `max_datagram_frame_size` and buffer DATAGRAM frames nothing
    reads (RFC 9250 uses streams alone). Now a peer sees `max_datagram_size()` as `None`, which the tests check
    (`tests/quic.rs` of `dedens-net` and `dedensd`). That quinn then closes the connection on a DATAGRAM frame
    (PROTOCOL_VIOLATION, as RFC 9221 §3 requires) is its behaviour, not tested here.
  - Driver (amends D51): the ring is made with `COOP_TASKRUN` and `TASKRUN_FLAG` (Linux 5.19), with no retry
    without those flags on EINVAL; Linux 6.0 is the floor for `io_uring` (D174). compio falls back to `poll` when
    the ring cannot be made (a seccomp filter, `kernel.io_uring_disabled`), with a `warn!` nobody sees, so the "serving" event has a `driver`
    field (`io_uring`, `poll`, or `mixed` if the threads differ), and on Linux a thread on `poll` is a warning at
    start, with the count of threads on it. compio's own logging (its `enable_log` feature) stays off: it
    instruments the driver's hot path, unmeasured. `tests/listeners.rs` expects `io_uring` on Linux, unless
    `DEDENS_TEST_ALLOW_POLL` is set (a container whose seccomp filter refuses it); the fallback itself is tested
    by forcing it (D147).
  - UDP receive (amends D64): the pause after a failed receive is per task, and the lock on the socket's stream is
    released before it, so the socket's other tasks keep receiving. A first error is retried at once and a second
    in a row after 100 ms, as D64 has it. `ResourceBusy` (`ENOBUFS`: the pool's 256 buffers, D49, are held by
    datagrams the kernel filled and the tasks have not read) is no failure but a wait for the tasks to read:
    `Receiving`, per task, yields 4 times, then sleeps 1 ms between tries, reset by a datagram. Yielding alone
    spins: on `io_uring` each retry is a submission the kernel refuses at once while the pool is empty.
    `just bench-dnsperf BASE two-sockets` (one core, two UDP ports, the first flooded, the second asked at 2000
    queries/s, `docs/benchmarks.md`) shows no loss and the same latency before and after (0.3 ms on average, 10-13 ms
    at most): the flood never emptied the pool, so it does not reach the case; the unit tests do.
  - A runtime is never dropped (`ManuallyDrop` in the thread's closure, `lib.rs`): dropping one on a thread that
    panicked or failed closes the ring and frees the buffers of operations the kernel may still write to, while the
    other threads serve on. The process ends right after the first thread does, and the kernel then closes the
    ring. No `unsafe`: `ManuallyDrop` is safe, a leak being so.
  - Reloads (amends D55, D64): `Current::replace` also wakes each thread, through a `flume` channel of one per
    thread (`Current::follow`, which subscribes before it reads the generation and the pipeline); a `follow` task
    per thread takes the new pipeline on it. An idle thread held the old one, its lists included (about 110 MB with
    the largest), until its next query. The hot path is unchanged: one atomic load of the generation per query, no
    bench needed. Rejected: a periodic check (a wake-up per thread each period for nothing, and the old one held
    till the next).
- D147 (amends D107) On Linux's `poll` fallback, UDP queries were answered with nothing: compio-driver 0.12.5's
  fused driver did not pass `set_result` on to the `poll` side of an operation, so `recv_from_multi` (D49) gave
  each datagram a length of 0 and the pipeline dropped it. TCP, DoT, DoQ, DoH and CoAP read otherwise and were
  answered. Any host refusing the ring hit it: Docker's default seccomp profile, `kernel.io_uring_disabled`. Fixed
  in compio (commit `8b82dbc` on `spnngl/compio` branch `fix/fusion-poll-set-result-v0.19`, on top of 0.19.2), taken
  through `[patch.crates-io]` of `compio-driver` at that commit, the one git source `deny.toml` allows, until a
  compio release has the fix; then the patch goes. Rejected: reading one datagram at a time on `poll` in dedensd
  (a second receive path to keep). `serve/mod.rs` tests the fallback by building the runtime on `poll`
  (`a_udp_socket_answers_on_the_poll_driver`), which every Linux and macOS run of the gate does.
- D174 (amends D107) Linux 6.0 is the floor for `io_uring`: before it, `dedensd` asks for `poll`. compio-driver
  (D147's commit `8b82dbc`) receives UDP by multishot `recvmsg` from 6.0 only (`sys/op/managed/iour.rs`); before,
  it pops a buffer from its pool by hand, which the `io_uring` pool refuses (`Unsupported`), so on 5.19 a UDP socket
  received nothing, its tasks retrying at debug level forever. `serve::runtime` reads the release by `uname` (nix's
  `feature` feature) and asks for `poll` below 6.0, or when the release does not read
  (`a_kernel_before_6_0_serves_on_poll`); the start's warning says 6.0. A UDP receive error that repeats is a
  warning, once a minute at most per task, so a deaf socket shows (`a_receive_error_that_repeats_is_warned_about`);
  a lone one, or a lack of free buffers, stays at debug. Rejected: a second UDP receive path for 5.19 in `dedensd`;
  fixing compio's fallback in the D147 patch (upstream's to fix, the patch kept to one fix).

- D106 (amends D71, D74, D75, D77; amended by D117) Validation cost counts what it costs: the debt of the admission bucket stops at
  one burst and a query in debt asks no more, and NSEC3 hashing is counted in SHA-1 blocks, as the salt and the name
  make them.
  - Debt: `Budgets::charge` (`dedens-server/src/budget.rs`; `Bucket::charge` of `validate.rs` until D117) floors the units at `-burst` (default -20 000). Before,
    2 000 expensive queries admitted together left about -770 000 units and validation shed for about 77 s after the
    flood stopped; now it admits again `burst / per_second + 1` s after (3 s by default: `admit` wants a unit above
    zero, and the clock counts whole seconds). The floor forgives the units above it, so a query is also stopped
    from spending them: `Check::next` charges the step it ran and, if the bucket is then in debt and the query would
    ask another question, ends it with `Progress::Shed`, answered as a query refused at `admit` is: SERVFAIL with
    EDE 14 (Not Ready), nothing held or cached (the response is not at fault, so not `Indeterminate`, which holds
    the failure), counted in `dedens_validations_total{verdict="shed"}` as a refusal is. The real bound: the work
    past the first debt is one validation step of each query in flight at that time, a step at most 130 units (the
    validator's `Budget` of 128 verifications and 8192 blocks, 2 units), and a few units for the common step; the
    floor then forgives it. A query in flight took a unit at `admit`, so they are at most `burst` plus the refill
    while they run. `per_query` bounds one query to within the step that goes over it, as `Check::next` checks
    after the step. Rejected: reserving `per_query` at admission and refunding the rest (the audit's first fix): it
    adds an exit path to each query's life in the pipeline to refund from, and a query that costs 2 units would
    still hold 256 while it runs. `charge` and `in_debt` take the second, as `admit` does, and count the refill
    earned until then first; `charge` moves the bucket's second to it. Before (audit 4), the seconds a bucket was
    idle before a charge repaid that charge at the next `admit`.
  - NSEC3 blocks: `Budget::nsec3_hash(salt, iterations, owner)` is the one way to hash with a budget: it spends the
    SHA-1 blocks the hash computes (RFC 5155 §5), then hashes (`spend_nsec3_blocks` is private, so no hash is
    unpaid): `blocks(owner wire length + salt length) + iterations * blocks(20 + salt length)`, with `blocks(n) =
    ceil((n + 9) / 64)`, the 9 being SHA-1's `0x80` and 64-bit length (FIPS 180-4 §5.1.1). The first computation
    hashes the owner name, the later ones a 20-octet hash, so a long name costs on the first only: `(iterations + 1)
    * blocks(max(owner, 20) + salt)` is an upper bound of this, and charges a name's first block to every
    iteration. A name with 55 octets or fewer with its salt, and a salt of 35 or fewer, cost one block a
    computation, `iterations + 1`, as before: that is every zone that follows RFC 9276 §3.1 (empty salt). The
    limits keep their numbers and change their unit, blocks: `Budget::DEFAULT_NSEC3_BLOCKS` 8192 (D71),
    `BLOCKS_PER_UNIT` 4096 an `Allowance` unit (D77), `Cost::nsec3_blocks` (D75), `Nsec3Blocks`. So 8192 blocks
    cover 54 names at 150 iterations and no salt as before, but 10 with a salt of 255 octets (755 blocks each): a
    salt is no longer a free multiplier of 5 on the CPU a response costs. `Unproven::UnsupportedHash` (D74) is gone:
    the chain keeps only SHA-1 records (RFC 5155 §8.1), so nothing made it. A block takes 93 ns at no salt, a little
    above the 90 ns the defaults were sized with, and less with a long salt (`docs/benchmarks.md`): 8192 blocks are
    0.8 ms and a unit 0.4 ms, kept. Rejected: refusing a salt over 64 octets as insecure (the audit's alternative):
    RFC 9276 §3.1 only tells zone operators to use none, RFC 5155 §3.1.4 allows 255, and refusing would change the
    verdict of zones that validate today, where counting changes only what a response may cost. Each chased CNAME
    name starts a validation with a fresh `Budget` (D77), so one query may spend 9 of them (the first and
    `MAX_CHASES`), 73 728 blocks, 18 units, 6.6 ms of hashing at most; the `Allowance` charges it as it goes.
  - Tests: `the_debt_of_a_flood_stops_at_one_burst`, `the_bucket_is_in_debt_only_below_zero` and
    `an_idle_period_does_not_repay_a_later_charge` in `budget.rs`,
    `the_debt_of_queries_in_flight_is_at_most_a_burst` and `a_flood_in_flight_asks_no_more_than_the_burst_allows` in
    `dedens-server/tests/dnssec.rs` (captured chains), `a_long_salt_costs_the_blocks_it_makes` in
    `dedens-dnssec/tests/denial.rs` (RFC 5155 Appendix A's records, salt rewritten) and the unit tests of
    `crypto/budget.rs` (block boundaries, the paid hash).

- D111 (amends D41) `Pipeline::receive` checks each upstream response against the question sent, as `dedens-net`
  does (D27, D50; RFC 5452 §9.1), so the core is safe on its own, driven by a transport of tomorrow or a test: QR
  set, opcode QUERY, exactly one question, equal to the one sent with its name in any case (RFC 4343 §4; `0x20` is
  the transport's, the core never sees the case sent). The question sent is the validator's while one of its
  questions is upstream (D77), the client's otherwise. A response failing a check is that server failing, as a
  timeout or SERVFAIL: the next server is asked, and after the last the failure is held (D43); nothing is stored
  from it. The ID is not checked: the transport picks it (D27), the core never knows it. Through `dedensd` this is
  the second check: the transport already drops such a datagram and goes on waiting. No new parsing, the decoded
  message is read: `miss` bench a/mx/txt_large 0.67-0.72/1.25-1.30/1.88-1.92 µs against 0.71/1.26/2.00 µs before,
  15 allocations in both. Rejected: leaving the check to `dedens-net` (the audit's L1: an unchecked transport
  sends uncached replies out as they came).

- D114 (amends D22, D27, D31, D41, D43, D77) Checks on what answers carry (audit step 15; L2, L3, S1.2):
  - AD is ours alone (L2): set only on data our validator checked secure, which is `dnssec: validate` (D77); RFC 6840
    §5.8, RFC 4035 §3.2.3. A forward stage without a validator clears upstream's AD in `Pipeline::receive`, over any
    transport, and the cache keeps such a response as `Checked::Unchecked`, which serves AD clear like `Insecure`
    (its TTL stays uncapped, D93). RFC 4035 §4.9.3 lets a stub trust AD from a trusted recursive server over a
    secure channel; rejected here, as the configuration says nothing of which servers are trusted, a stage may mix
    plain and encrypted ones, and the cache would then serve one server's AD for another's data. Migration: a
    forward to `tls://9.9.9.9` with `dnssec: off` no longer passes AD; set `dnssec: validate`. An opt-in
    `trust_upstream_ad` is in `docs/TODECIDE.md`.
  - Fallbacks (L3). A query changed by a fallback (TC to TCP, EDNS dropped, BADCOOKIE) goes with another ID (RFC
    5452 §9.2); it was the next one, which a forger that saw one ID guessed. `Exchange::start` takes four spare IDs
    from the caller, the most such changes in one exchange, and `Client` draws them at random with the first ID, so the
    exchange stays sans-IO (D31). A spare ID equal to the one before is not used. EDNS is dropped (RFC 6891 §7) only
    on a FORMERR or NOTIMP that has the question and no OPT, and never once a response of the exchange had an OPT
    (`EdnsState`). A FORMERR or NOTIMP without the question is the response: no downgrade, no second query. This
    does not make the downgrade unforgeable: a forger still needs the ID and the port (RFC 5452 §9 is the defence),
    and now the question too, in its case when `0x20` is on, which a question-less response spared it. Cost: a legacy
    server that answers an EDNS query with FORMERR and no question is no longer asked again without EDNS; its
    FORMERR is the result, and `+noedns` asks without.
  - ANY (S1.2): a query of QTYPE ANY over UDP or CoAP is answered by the forward stage, after the plugins (which
    keep their local answers) and the RD check, with NOERROR, TC set and no record: the question and our OPT, so
    never larger than the query. No upstream query, no cache read or write: the cache key has no transport, so
    the entry a TCP client stored would answer UDP clients in full. The client asks again over TCP (RFC 7766 §3).
    Over TCP, TLS, QUIC, HTTPS and ODoH ANY is answered as any query, from upstream or the cache: RFC 8482 §4.4
    lets a responder differ per transport, and those transports show the source address. The class is not
    looked at: ANY of QCLASS CH or ANY is truncated like one of IN. An empty, truncated response is not one of
    the modes of RFC 8482 §4.1-4.3, only a use of §4.4's freedom with RFC 7766's retry.
  - ANY, limits: a client that does not retry over TCP, such as DoC over CoAP (D81, no TCP), gets no ANY answer
    at all; ANY to a resolver is a diagnostic, and over TCP it works.
  - ANY, rejected: §4.2, a synthesized HINFO (or §4.1, one cached RRset): it needs a record for names that do not
    exist or are CNAMEs, a signature for DO, and a TTL, each a new claim by a forwarder that does not know the zone;
    §4.3, a guess: needs upstream. Truncation says nothing about the data.
  Tests: `dedens-server/tests/{dnssec,wire}.rs`, `dedens-net/tests/exchange.rs`,
  `dedens-cache/tests/checked.rs`.
- D115 (amends D42, D44, D45, D57, D66, D79; amended by D120, D122, D222) Configuration bounds, from the audit (L14, L15, E5): what the file
  says is held to what the server can bear, and what a variable holds cannot become configuration.
  - Key files. One check, `config::guard_key`, on the open file (no swap between check and read), for the TLS key
    and the ODoH key (D79, which warned on any group or other bit): a key others can access (`& 0o007`) is refused,
    at start and at a reload, which then serves the previous configuration on (D55, D66); one its group can access
    (`& 0o070`) is read with a warning, for a key shared through a group (Debian's `ssl-cert`). `ssh` and PostgreSQL
    refuse a key others can access; PostgreSQL allows its group on a root-owned key. Nothing is checked off Unix.
    A Kubernetes Secret volume is 0644 by default: set `defaultMode` 0400 (or 0440 with `fsGroup`).
  - Patience (D45). A forward stage's `timeout_ms` is at most 30000 and `tries` at most 5; above, the file is
    refused. 30 s is the cap of the system resolver's `timeout` (`resolv.conf(5)`), between the 4 s a BIND stub
    resolver starts at and the 45 s ceiling of BIND's backoff (RFC 1536 §1); 5 is the cap of its `attempts` and
    Unbound's `outbound-msg-retry` default. A query waits at most servers × `tries` × `timeout_ms` and holds its
    slot (D47) all that time; a typo (`timeout_ms: 300000000`, 3.5 days, or `tries: 255`) held it for good.
    The ODoH proxy's `timeout_ms` (D94) is not capped here.
  - Variables (D44). A `${VAR}` value is one YAML value, never YAML. A plain value (ASCII letters and digits,
    `_./:@+=%~#-`, not starting with `#`, `@` or `%` or a document marker, not ending in `:`) stays as it is, so
    ports, addresses, URLs and paths work anywhere, in a number or beside text. Any other value must stand alone
    as a value (after `key:`, `-`, `[`, `,`, `{`, before the end, a comment, `,`, `]`, `}`) and is written in single
    quotes, or sit right between quotes of the template, and is escaped for them; elsewhere it is refused. Where it
    stands is read from the template's YAML up to it, across lines: the quoted scalar open (a quote opens one only
    where a scalar may start), flow depth outside quotes, a plain or block scalar going on; adjacent characters
    alone let `{k: 'a"${V}"b'}` escape for double quotes inside single ones, an injection. A plain value
    YAML reads as null (`~`, `null`, `Null`, `NULL`) is quoted too when alone: `user: ${USER}` with `USER=null`
    would read as no `user`, no drop of root (`a_value_that_reads_as_null_is_text`). A control
    character or line break is refused. `${VAR:-default}` text is the template's and stays as written. Rejected:
    quoting every value (breaks a number and a value inside the template's own quotes) and substituting in the
    parsed tree (loses the line numbers of errors and numbers' types).
  - Saved lists (D57, D104). A copy that does not exist yet is an empty list, so a blocklist fails open until the
    first fetch; a copy that is no list is warned about and left out, a copy not in UTF-8 too (the downloader saves
    only text: it was changed on disk). Unless it reads as a list with TLDs, as the downloader checks it, its version
    tag is removed: kept, each fetch got a 304 and the copy stayed out for good. A copy that exists and cannot be read (permissions, a directory) refuses
    the start or the reload, as before: serving without the list would not mend when the next fetch runs. Now tested and documented.
  - `threads` (D42). Serving threads, 1 to 1024, fixed at start (a reload warns, as for `listen`). Default as before:
    one per core on Linux, one elsewhere; above 1 off Linux is refused, where `SO_REUSEPORT` spreads nothing and a
    second thread would serve no query. Each thread costs about 1 MiB of buffers (D49), 64 KiB of scratch and a 4 MiB
    receive buffer per UDP socket, so fewer threads than cores serve a small host; 1024 stops a typo.
  - Tests: `a_key_readable_by_others_is_refused` (`tests/listeners.rs`: refused, kept on a reload, group warned),
    `a_long_key_file_is_refused_and_an_exposed_one_too` (`odoh/mod.rs`), `forward_patience_is_bounded`,
    `a_variable_cannot_inject_yaml`, `a_value_is_the_text_it_stands_for` (every text of up to three characters
    from an alphabet of YAML's syntax, in five templates: read back as that text or refused, which stands for a
    fuzz target, `dedensd` being a binary), `an_unreadable_saved_list_refuses_the_start`, `threads_are_bounded`,
    `threads_default_to_the_cores_on_linux` (`config/limits.rs`), `threads_set_the_serving_threads` (`tests/listeners.rs`).
    Test and bench key files are written 0600 (`util::write_key`). No hot path touched, no bench.
- D116 (amends D22, D44; amended by D118, D193) The cache's memory, evictions and truncated hits (audit step 18; L12, E8, P1):
  - Memory (L12). `capacity` counts everything a shard holds: the keys and responses, and `SLOT_COST` for each slot
    of the slab, live or free. `SLOT_COST` is the sum of what a slot takes in each table at the worst moment of its
    growth, rounded up to 16: the slab slot (`size_of::<Option<Entry>>()`, the `u64` cache mark of D118 in its
    response, grown by an eighth at a time); its bucket in the index (a `(u64, u32)` and a control byte, 16
    buckets for 7 items just after the table doubled); the two queues and the free list (a `u32` each, twice as many
    places as items); its ghost (a stamp as the index's bucket, and two `(u64, u64)` places of the ghost queue,
    twice as many as ghosts). The constants are in `shard.rs`; `a_slot_costs_what_the_tables_take_at_worst` finds
    each one's worst ratio on the real tables. Free slots count too, so the slab cannot take memory the budget does
    not see; it stops at the slot count the budget allows beside one largest entry. The allocator's own rounding
    and the transient buffers of an insert and of a compaction are not counted.
  - A shard that has gone mostly free is compacted (`Shard::compact`): at the end of an insert, when more than half
    the slots are free, the live entries are renumbered, the slab is rebuilt at its length and the index, the queues
    and the ghosts give back what they hold. Without it a flood of failure records (a slot and a key) left the
    slab at its peak, charged for good, and 1 KB responses after it found a tenth of the room. It is O(entries)
    under the lock, and happens after as many frees as there are live slots, so each insert pays a constant on
    average. `tests/memory.rs` counts the bytes held by the allocator (`stats_alloc`, a safe dev-dependency: no
    `unsafe` of ours) over five workloads, the last failures then large responses (it holds at least 80% of the
    entries the budget allows), and the worst it sees is below the capacity (`docs/benchmarks.md`). It reads the
    memory between operations, so it does not see the worst growth: the unit test above holds that. Rejected: a rule
    of thumb of 20-25% on top of the capacity, true for one workload only.
  - `Config::max_entry_bytes` (`Option<usize>`): the most an entry's key and response take, as stored
    (`Response::cost`: the wire, 2 bytes a record, and the bits of the cuts). A larger response is answered and not
    stored (`NotCached::TooLarge`, found by `Response::build` before the lock), and the stored one under that key,
    its failure count and its hold go (an answer too large to store must not leave an older one to be served, nor
    a hold to refuse it; so do an answer of TTL 0, a negative one without SOA and one for a client subnet, which
    outdate the stored one as much, RFC 8767 §4; a response refused as broken or as no answer to the query, which
    may be forged, leaves it). It was refused only when it was larger than a whole shard, so one 60 KiB response could
    empty the small queue, a tenth of the shard, of the entries asked once. Unset, the limit is 8 KiB (about 450 A
    records), or a tenth of a shard's share of `capacity` less `SLOT_COST` when that is less: no default
    `capacity` is refused for it. Refused: a set value under the longest key (a failure record is a key and nothing
    else, so one always fits) or over a shard's share less `SLOT_COST`; a derived one under the longest key, naming
    the least capacity (`ConfigError::EntryBytes`, `Capacity`). Raising it past a tenth of a shard's share brings the
    churn back; the doc says so, the code does not refuse. In `dedensd`: `cache: max_entry_bytes`.
  - The slots count against the budget, so a given `capacity` holds fewer entries: a response of one address under
    a short name counts 344 bytes, 200 before, 42% fewer of them; one of 1.2 KB about 10% fewer. The old count left
    the tables out, and the memory it let a cache hold was 1.06x to 2.06x the capacity: `capacity` is now the memory
    a deployment gives, not the bytes of payload.
  - Evictions (E8). `Shard::evict` spares an entry of main with hits by sending it to the back and taking a hit
    off, at most `MAX_ROTATIONS` = 32 times in a call. It passed over an entry up to three times before (3n for n
    entries, under the shard lock: `insert_evicting_hot`). After the
    bound the eviction takes from small when it holds entries other than the one coming in, else the front of main,
    hits or not: an attack of hot names must not push out the entries asked once while the hot ones stay hot
    (`a_spent_eviction_takes_from_small_before_main`). An entry of small with hits moves to main once and does not
    count: a warm-up of many hit names, then a scan, must still keep the names
    (`serving_what_was_just_stored_keeps_scan_resistance`). K is a bound on the work under the lock, not a tuning
    of the ratio: `examples/hit_ratio.rs` (`docs/benchmarks.md`) gives the same ratio to four digits for any K from
    1 to unbounded, and lower for 0. 32 keeps the scan short. The sweep is on Zipf draws of equal-size entries, which
    say little of resolvers' traffic (sizes, bursts, one-off scans): replaying a real
    capture is in `docs/TODECIDE.md`, and the example reads one (`--trace`). Rejected: aging all entries at once
    (as much work, in one call), a cap in bytes (an entry costs the same to pass over, large or small).
  - Truncated hits (P1). A response larger than the client's buffer (no EDNS: 512 bytes) is cut from the stored
    wire, in the lookup and under the lock, with no allocation: the stored bytes hold, after the wire and the TTL
    offsets, one bit for each count of additional records that leaves no `RRset` split, built at insert as
    `Message::encode_truncated` does (D10). The end of each record is its TTL offset, plus 6, plus its RDLENGTH. The
    cut keeps the records that fit, and only whole `RRset`s of the additional section when only those are lost: the
    bytes of `encode_truncated`, and TC set exactly when it sets it (an answer or authority record lost).
    `tests/rfc.rs` (RFC 2181 §9) holds the two to each other for random messages and sizes and for every buffer
    size over the captured responses; the fuzz target `cache_insert` compares the bytes and whether anything was
    cut. `hit_truncated` allocates nothing and is within 1.1x of a hit that fits whole (the audit asked for 2x;
    `docs/benchmarks.md`). `Shared`, its `Arc` and the second phase of `Cache::lookup` are gone: a response is one
    `Box<[u8]>`. A response with a stray OPT record (no TTL offset) is refused as `Violations`. A stale hit
    leaves room for its EDE option (`STALE_ROOM`) only for a query with EDNS, the only one the server appends it
    for; without EDNS the whole 512 bytes are the answer's.
  Tests: `dedens-cache/tests/{memory,allocations,rfc}.rs`, `Shard` unit tests
  (`an_eviction_passes_over_a_bounded_number_of_entries`,
  `a_spent_eviction_takes_from_small_before_main`, `a_shard_mostly_free_is_compacted`),
  `tests/cache.rs` (`an_entry_over_max_entry_bytes_is_refused`, `max_entry_bytes_is_inclusive`,
  `max_entry_bytes_is_checked_against_the_other_bounds`, `an_unset_max_entry_bytes_follows_the_capacity`,
  `a_response_too_large_clears_what_was_held`, `a_stale_hit_leaves_room_only_for_a_query_with_edns`).
- D117 (amends D77, D79, D94, D106; builds on D91, D113; amended by D186) Client budgets, from the audit (S3, S14): what one client can
  spend of a shared limit is bounded before the shared limit is. Two places had one budget for all: the validation
  allowance (D77) and the ODoH target's decapsulations (D79).
  - One keyed table (`Budgets`, `dedens-server/src/budget.rs`) for both: a client's key is its network, a /24 of
    IPv4 and a /48 of IPv6 (an IPv4-mapped address counts as IPv4), hashed with a random key into a fixed table
    of 2^16 words (512 KiB). Memory does not grow with the clients; two networks that collide share a bucket, as
    in D113. A word is one `AtomicU64`, the last second and the debt of D106; no lock, and a refusal that changes
    nothing writes nothing, so a flood does not make the cores fight for the line. The global allowance is the
    same type with one slot, so D106's debt is one piece of code. The prefix is /48 where D113's is /56: a site is
    given a /48, and a holder of one would otherwise have 256 buckets of work; D113 limits answers, which a
    holder of many /56 does not gain from the same way.
  - The key has a proven bit: a connection or a valid Server Cookie (D113) cannot be spoofed, so those queries
    have a bucket of their own and a flood from spoofed UDP sources of a network does not shed them. DoC, CoAP
    over UDP, is no connection: its source is unproven without a valid cookie.
  - Validation (S3). `Pipeline::query` passes the source (address, proven bit) and its `now` (the cache's clock,
    D43, monotonic; the validator keeps reading the wall clock for signatures) to `Validating::admit`, which takes
    one unit of the network's share, then one of the global allowance; if the second refuses, the query keeps the
    first while it waits for the allowance and gives it back if shed (D186; ODoH and DNSCrypt, which do not wait,
    call `Budgets::admit_within`, which gives it back at once). `Check::next` charges both with what the validation spent (D106) and sheds when either is in debt:
    SERVFAIL with EDE 14, nothing held, counted `verdict="shed_share"` for the share and `verdict="shed"` for
    the allowance. Cache hits, CD and classes other than IN cost neither, as before. A source on D113's
    `rrl.exempt` list has no share and still spends the allowance. `client_share: {rate, burst}` on the forward
    stage, default 1000 and 2000, a tenth of the allowance of a server of one or two threads (D77 scales it by the
    threads, not the share), so that ten networks at their share spend all of it there and no one network can:
    2000 units are about 160 cold validations (`docs/benchmarks.md`). A reload keeps the
    key cache and restarts the shares only when the setting changed.
  - ODoH (S14). Before `dedens_odoh::Message::parse` and the HPKE open, `odoh::Service::open` takes one unit of the
    client network's budget (`odoh.client_budget`, default 1000 and 2000: 3.5% of a core at 34.6 µs a
    decapsulation) and one of the global one (`odoh.budget`, default 10 000 and 20 000: a third of a core), and
    gives the first back if the second refuses. A QUIC peer completed its handshake: its address is proven.
    Exempt sources pay no network unit. Past a budget the request is 503 (RFC 9230 §4.3 leaves errors to DoH's),
    counted `dedensd_odoh_limited_total{budget}` and logged at debug, whatever the body: the refusal says nothing
    about the message. Read at start with the rest of `odoh` (D79). A target sees its proxy's address, not the
    client's (D91), and the pipeline its source address likewise: all the clients of one proxy spend one network
    budget and one validation share, so a target behind a busy proxy raises them, or lists the proxy in
    `rrl.exempt`.
  - Why these numbers: a decapsulation is 34.6 µs, a cold validation 12 units of about 10 µs, and taking a unit
    from the table a few ns (`docs/benchmarks.md`): the check costs thousands of times less than what it guards.
  - Rejected: a map of clients with eviction (an attacker evicts); tables per thread (a client spreading over
    threads gets the budget of each); a budget per connection (a connection is cheap to open); places per thread
    for decapsulations held through the exchange (the open is synchronous on the thread, so places bound the
    exchanges in flight and not the CPU, and a global budget bounds the CPU; the upstream queries in flight have
    their own slots); no exemption for validation shares either way (a proxy hiding clients is in `rrl.exempt`, as
    D113 says).
  - Limits are in `docs/TODECIDE.md`. Tests: `a_client_over_its_share_cannot_shed_another_client`,
    `a_proven_client_is_not_shed_by_the_unproven_ones_of_its_network`, `an_exempt_source_has_no_share`
    (`crates/dedens-server/tests/dnssec.rs`, the first written first),
    `a_query_the_allowance_refuses_keeps_its_unit_of_the_share` (`crates/dedens-server/src/validate.rs`), the unit
    tests of `crates/dedens-server/src/budget.rs`, `a_flood_from_one_network_does_not_stop_the_others`,
    `many_networks_open_no_more_than_the_global_budget`, `an_exempt_source_pays_only_the_global_budget`
    (`apps/dedensd/src/odoh/mod.rs`), `d117_a_flood_of_posts_past_a_budget_is_503_before_it_is_opened`
    (`apps/dedensd/tests/odoh.rs`), `a_client_share_is_set_per_stage_and_reload_keeps_the_keys`
    (`apps/dedensd/src/config/upstream.rs`), `an_odoh_target_has_limits` (`apps/dedensd/src/config/keys.rs`). No
    fuzz target: the key is an address; the ODoH parser has its own. Benches: `serve_shed_share`, `serve_cold`,
    `serve_warm`, `serve_shed` (`crates/dedens-bench/benches/dnssec.rs`), `budget_admit`, `budget_admit_within`,
    `budget_refuse`, `budget_refuse_one_network`, `decrypt_query_message` (`crates/dedens-bench/benches/odoh.rs`).

- D118 (amends D22, D54, D56, D57, D116; amended by D120) Blocklist targets, from the audit (S13, S15): a name is no longer reached by a CNAME to
  a blocked one, and a one-label entry no longer blocks a top-level domain unless asked.
  - Response hook (D54). A plugin may also review the responses of the stages after it: `Plugin::reviewer` returns
    `Option<&dyn Reviewer>` (none by default; it must not change over the plugin's life, the pipeline reads it
    once when built), and `Reviewer::review(query, response)` inspects the decoded response and may return an
    `Answer`, which replaces it. It cannot alter a response, only refuse it, so D54's rule (a plugin answers from
    local data) holds. It runs on a response of the forward stage after the plugin and on a hit of a cache stage
    after it. A plugin's own answer never reaches it (the pipeline returns at once), nor does a replacement, and
    no plugin reviews any plugin's answer. A refused response from a prefetch or a stale refresh (D45) is
    dropped. One refused hit may set the entry's prefetch flag without a prefetch following: harmless, and the
    hit still counts in the cache metrics.
  - Where it runs, what is stored. A validating forward stage (D77): the first upstream response is reviewed
    before the validation starts (a refused one is not worth its DS and DNSKEY questions; its admission's unit stays
    taken, D117: the response was read and reviewed), and not stored when refused: unvalidated, it has no verdict to
    be stored with. The answer `Finish::deliver` ends with (a validated one: the first response again, which the
    chase leaves as it is; a client's with CD, unvalidated; a recursion's) is reviewed before it is stored, and one
    refused is stored with its verdict, as below (audit 4: it was not, and a repeat with CD went upstream each
    time). A stage without validator: the response is reviewed before it is stored; a refused one is stored all the
    same, unmarked, and refused again on each hit, as the block answer itself is never cached (a block action may
    change at a reload, a response is the cache's only unit): not storing it would send each repeat upstream. Not
    stored when the refusing plugin is after the cache stage, which a hit does not ask.
  - Cost of a hit. The cache's reply is wire bytes, and `dedens-proto` has no allocation-free walker, so a hit
    reviewed decodes it. Each pipeline takes an id from a process-wide counter (a reload builds a new pipeline, so
    a new id); a response that passed the review is stored with the id as the cache's opaque mark (`Cache::insert`,
    `Hit::mark`), and a hit with the pipeline's id is served as it is, without decoding. A hit with another mark
    (stored before a reload, or unmarked) is decoded and reviewed once, then marked (`Cache::mark`, set only if
    the entry still has the mark that was read). Per stage, the pipeline knows when no plugin before it reviews, and
    a hit there is served as before. The race left: a query in flight from an older pipeline stores a response
    marked with its old id between a hit and its marking, which then takes the new id; it passed the older
    pipeline's review, whose lists are those of the previous configuration: one query's response, until its TTL.
    The mark is a field of the entry's response, so `SLOT_COST` counts it through `size_of::<Option<Entry>>()` (the
    `u64` D116 had reserved for it is that field, not an extra); a compaction moves entries whole and keeps it, and
    an insert refused as too large clears the response and its mark with it (`a_mark_follows_the_stored_response`
    and `a_response_too_large_clears_what_was_held` hold both).
    Rejected: (b) an allocation-free walker in `dedens-proto` read on each hit (a public wire-walking API to
    maintain, and a cost on every hit, not once per entry); (c) flushing the cache when the lists change (a cold
    cache on each list refresh and SIGHUP, a thundering herd upstream). Numbers in `docs/benchmarks.md`.
  - Blocklist. The chain is followed from the query name: each hop is the CNAME owned by the name reached, whose
    target is looked up as a query name is, allowlist included (D56); a DNAME above that name (RFC 6672 §2.1, its
    RDATA read by `Name::from_uncompressed`, a malformed one left to the client) has its target looked up too,
    and the DNAME with the CNAME synthesized from it (RFC 6672 §2.2) is one hop. Records on no chain are
    ignored, and so is a second CNAME for one name (RFC 1034 §3.6.2). The first blocked target gives the reply of a
    blocked query name for the client's question, EDE 15 Blocked included. At most `MAX_HOPS` (16, above any
    mainstream resolver's chain limit) hops are followed; a response whose chain goes on after them, or loops,
    is answered SERVFAIL (EDE 0 Other), not Blocked: a client following it would reach names nobody looked up.
    A query name the allowlist lets through is not reviewed (one lookup): the user allowed it, and what it points
    to is the list's decision at the name's owner's request. Not looked at: targets of MX, SRV, NS, SVCB and HTTPS
    records (a query for those names is a query for a name of the list when the client follows them), and records
    outside the answer section. Not checked against Pi-hole's behaviour here: no source access in this work.
  - One label (S15). A plain line of one label (`com`, `*.com`) is an error in the server's own configuration,
    a skipped line (counted in `Read::skipped`) in a downloaded list (D56), whose line number the error carries
    (`LineErrorKind::SingleLabel`). The rule is single-sourced in D56. Opt-in: a blocklist stage with `tlds: true`
    reads one-label lines as names, in all its sources, for the lists of top-level domains that exist (`zip`,
    `mov`); the cost is that a mistake blocking `com` is then read as asked. A download is checked, before it is
    saved, as a format only (`Names::check(Tlds::Allow)`: one-label lines are names), because the stage reading the saved copy
    decides: on a stage without `tlds` those lines are skipped and the copy of a list made of them is left out
    with a warning. Hosts-format lines keep leaving one-label names out, as D54 says.
  - Test data. Real captures where a capture holds the shape (`cname_to_insecure`, `dname_answer` and the
    `dedens-proto` chains); the chains of 16, 17 hops and the loop are hand-built: no real server sends so long
    a chain.
  - Rejected: reviewing in the plugin's `answer` (it sees the query only; a CNAME comes from upstream); checking
    the chain by recursion (D54: no upstream from a plugin); a reviewer chain applied to every stage (a plugin
    after the forward stage cannot have seen the response).
  - Tests: `a_listed_cname_target_blocks_the_response`, `a_listed_dname_target_blocks_the_response`,
    `the_allowlist_decides_for_targets_as_for_names`, `a_blocked_response_is_answered_as_the_action_says`,
    `a_blocklist_of_allowed_names_only_reviews_nothing`, `a_chain_over_the_bound_is_servfail`,
    `a_dname_and_its_cname_are_one_hop`, `a_chain_to_a_listed_name_is_not_served`,
    `a_top_level_domain_is_no_plain_entry`, `a_top_level_domain_is_an_entry_when_the_lists_take_them`,
    `a_hosts_line_leaves_a_top_level_domain_out` (`dedens-plugins/tests/blocklist.rs`);
    `blocklists_take_top_level_domains_when_told` (`config/sources.rs`); `a_mark_follows_the_stored_response`
    (`dedens-cache/tests/cache.rs`); `dedens-proto/tests/rdata.rs` (`Name::from_uncompressed`);
    `a_response_a_plugin_replaces_is_stored_and_refused_on_a_hit`,
    `a_response_a_plugin_after_the_cache_replaces_is_not_stored`,
    `a_response_no_plugin_replaces_is_cached_and_reviewed_once`, `a_reload_reviews_an_entry_again_once`,
    `a_plugin_does_not_review_its_own_answers`, `a_plugin_after_the_forward_stage_is_not_asked`,
    `a_validated_response_is_reviewed`, `a_delivered_response_refused_is_stored_and_refused_on_a_hit`,
    `a_delivered_response_kept_is_reviewed_once` (`dedens-server/tests/stages.rs`); fuzz `parse_lists` runs a chain of
    arbitrary names through a blocklist, a cache and a forward stage, the reply and the hit checked against a
    plain model. Bench: `benches/blocklist.rs` `review`, `hit`.
- D119 (amends D61, D83, D109; amended by D121, D239; builds on D117) What a QUIC peer can make the server hold, from the audit (S2): h3
  0.0.8 reads a stream into memory while it waits for the end of a frame whose length the peer declared, and the
  read returns the QUIC credit. A reserved frame of 2^61 bytes on the control stream, or a HEADERS frame of 2^30 on
  each request stream, filled slowly (any packet resets the idle time), is buffered without limit;
  `max_field_section_size` (D109) is checked only once the frame is whole. Quinn's defaults (1.25 MB a stream, no
  limit a connection) bound nothing either.
  - Windows (RFC 9000 §4.1), `dedens-net/src/quic.rs`. The server's QUIC endpoint (DoQ and HTTP/3):
    `RECEIVE_WINDOW` and `STREAM_RECEIVE_WINDOW`, sized from the largest DNS message, 65535 bytes behind its
    two-byte length (RFC 9250 §4.2) plus the HTTP/3 framing: one stream holds one message whole, a connection holds
    a few, with the control and QPACK streams. A larger message waits for credit, it is not refused. The client's
    (`Dialer`): `STREAM_RECEIVE_WINDOW` and `CLIENT_RECEIVE_WINDOW`, larger, since the replies of every client of a
    forwarder share one connection to an upstream (D61, D83) and the window over the round trip caps its throughput.
    The windows bound what is in flight, not what h3 buffers (above).
  - Budget (`apps/dedensd/src/serve/h3_budget.rs`): the server counts the bytes an HTTP/3 connection received (quinn's
    `stats().udp_rx.bytes`, the datagrams, before they are decrypted) and, at `BUDGET`, sends `GOAWAY` (RFC 9114
    §5.2, h3's `Connection::shutdown(0)`): the connection rotates, as a long one does, and the memory h3 holds for
    it goes with it. It is closed with `H3_EXCESSIVE_LOAD` (0x107, §8.1, §10.5) once it passes `BUDGET` plus
    `RECEIVE_WINDOW`, or does not end `DRAIN` after `GOAWAY`. An honest client is not cut: the requests accepted
    before `GOAWAY` are answered (the connection ends only once none is in flight, and `DRAIN_QUIET` after both the
    last datagram received (D239) and the last reply: finishing a stream only queues the reply, which the close
    would drop), and dedens' client opens a new connection for the next query (`http3.rs`: a rejected or closed connection is
    set aside, not reused).
  - Bound: one sweeper task per serving thread (`Thread::h3`) checks its HTTP/3 connections every `CHECK` (quinn has
    no event for bytes received), whatever their number; it ends when none is left, and holds them weakly, so a
    connection is checked as long as its service or a request on it lives. A peer returning its credit at once sends
    `RECEIVE_WINDOW` a round trip, so a connection is closed holding at most `BUDGET` + `RECEIVE_WINDOW` × (1 +
    `CHECK` / round trip): 9.25 MiB at a round trip of 1 ms, 4.5 MiB at 20 ms. Per thread, `TCP_CONNECTIONS` times
    that: 2.3 GiB and 1.1 GiB, reached only by 256 attackers each past Retry; before D119 it had no limit. `BUDGET` trades that
    memory against rotation: a client at 1 000 queries a second changes connection every 25 s. DoQ needs no budget: a stream is read up to one message, within `TCP_IDLE`.
  - Costs: a datagram counted before decryption means junk addressed to a connection can make it rotate, which costs
    its client a handshake. Rejected: a maximum lifetime (bounds time, not bytes: an attacker's rate is the window
    over the round trip, so a minute holds gigabytes); a hard close at `BUDGET` (it kills the requests of an honest
    connection in flight, which lost queries in the first version); a timer per connection (a task for each; one
    per thread does as well); a budget of the bytes of unfinished frames (h3 does not tell); the windows alone (h3
    reads on); a budget on the client's side (the servers it dials are its operator's choice; open in
    `docs/TODECIDE.md`).
  - The h3 fix (hyperium/h3 branch, not in 0.0.8): a declared length above a bound is refused before the frame is
    buffered (RFC 9114 §7.1, §10.5), unknown frames are discarded as they arrive. The budget goes when a release
    carries it (`docs/TODECIDE.md`).
  - Tests (`apps/dedensd/tests/doh.rs`, `h3_frames`): `s10_5_a_control_frame_that_never_ends_closes_the_connection`,
    `s10_5_request_headers_that_never_end_close_the_connection` (written first, red without the budget: 27 MiB and
    64 MiB sent, no `H3_EXCESSIVE_LOAD`; green: closed before the sent bytes pass the bound), and
    `s5_2_a_busy_connection_is_rotated_not_closed` (60 000 queries over dedens' own client, all answered, the
    server rotating at least twice). No fuzz target: nothing new is parsed. Bench: `docs/benchmarks.md`.
- D239 (amends D119) A connection sent `GOAWAY` is quiet `DRAIN_QUIET` after the last datagram it received, not
  after the last request taken (`apps/dedensd/src/serve/http3.rs`, `requests`). A request that crossed `GOAWAY`
  is refused by h3 inside `accept`, which then ends: the refusal is queued, not taken as a request, so the task saw
  a quiet past and closed the connection over it when its thread had been busy for longer than `DRAIN_QUIET`; the
  client read a reset or a close in place of `H3_REQUEST_REJECTED`. The bytes received (`stats().udp_rx.bytes`,
  `H3Budget::received`) grow with any packet, a refused request's included. The count is read just before each
  `accept`, which is polled in the same run and sees the request those bytes brought (quinn-proto counts a datagram
  and makes its stream acceptable together): bytes first seen there restart the quiet from that moment, not from
  when the task looks, and bytes that came during the `accept` wait for one of their own. The guarantee is the
  `accept` that follows the count, not reading the count late: `compio::time::timeout` picks at random among ready
  branches, so a stalled thread may see the tick before the request. Junk in the name of the connection counts too
  (as for the budget, `h3_budget.rs`): it holds the connection up to `DRAIN` at most, then `H3_EXCESSIVE_LOAD` closes
  it in place of `H3_NO_ERROR`; a client that keeps sending does the same, as before. The rule is `Drain::ended`
  (`http3.rs`), a pure function. Rejected: a longer `DRAIN_QUIET` (narrows the race, keeps it); timing the quiet
  from the count when it is read (a thread stalled between two reads closes over a request not yet refused). Tests:
  `a_drain_ends_once_drain_quiet_has_passed`, `new_bytes_restart_the_drain_from_the_accept_that_saw_them`,
  `bytes_that_came_during_the_accept_block_the_drain` and `a_reply_or_a_request_in_flight_holds_the_drain`
  (`http3.rs`, synthetic instants: the decision cannot be observed by a test over sockets, a race);
  `s5_2_a_request_that_crosses_goaway_is_refused` (`tests/doh.rs`) holds the last request taken before `GOAWAY`
  open, its body unsent, so the requests after it cross `GOAWAY` on a connection that cannot end, then answers it
  and checks the `H3_NO_ERROR` close. Left: compio-quic 0.8.2 drops a connection's `CONNECTION_CLOSE` when its
  thread stalls past the closing period (`docs/TODECIDE.md`).
- D120 (amends D54, D56, D57, D58, D104, D110, D115, D118) Lists read once, kept across reloads (audit step 19, E3):
  - Decision. A list is parsed once per load, into `dedens_plugins::Names`: its name hashes sorted and
    deduplicated (8 bytes a name) with their label counts, one-label lines apart (D118). `dedensd` keeps a `Store`
    (`src/lists.rs`) across reloads, owned by the thread that reloads, with one `Names` per source: inline
    `entries` (same text, same `tlds`), a `file` (same `tlds`, and the stamp of the open handle it is read through:
    size, mtime, device, inode, ctime, as git stamps), a saved copy (the same stamp, or put there by the
    downloader, which parses a text once, to check it (D57) and to hand it over). A source whose stamp changed, or
    that cannot be opened (D115), is read again; a source no stage uses is dropped. A stage side (block, allow) is
    one `Merged` set, the union of its sources, as D110 looks up: the store keeps it for the same sources in the
    same order and `tlds`, so a stage whose sources did not change keeps its set (stages naming the same sources
    share one) and a changed list rebuilds only the sets of the stages that use it. The set is sized from the
    deduplicated union, and the names in more than one source or repeated in one are the logged duplicates (D56).
  - Rationale (E3, six published lists, 2.68M lines, 2.14M names, as one stage): a reload after one list changed
    parsed all six and took 0.64-0.80 s (peak +52 MB); it parses one and takes 0.14-0.19 s (peak +37 MB), the
    downloaded list is parsed once, not twice, and the reload after it reads nothing; lookups are D110's
    (`docs/benchmarks.md`). One hash key per process, drawn once, so any `Names` fits any `Merged` (D58).
  - Memory: the store holds 8 B a name of each source (21 MB for those six) beside the merged set of the stages
    (9 B a bucket, 38 MB); a reload builds the new set while the old one serves. A text is read with
    `read_to_string`; the 256 MiB bound (D104) is unchanged.
  - Unchanged: answers, errors (`entry N`, `` `file` line N ``, `reading `copy```), a copy that is missing, not a
    list or unreadable (D115); a failed reload keeps the store as it was, bar the sources it had read.
  - Observable: info `list parsed` (`kind` entries, file or saved copy) and `lists merged` (sources, names).
  - Rejected: a set per source looked up in turn (a lookup costs sources × labels: 0.2-1.5 µs a suffix with 20
    large sets against 7-46 ns, and keeping the names of duplicates across sets made a reload quadratic: 2.1 s for
    50 × 200k names against 0.35 s); a Bloom filter in front (more code, still a lookup per source); the
    content hash of a file (reads every list at every reload, the cost removed); mtime and size alone (a file
    rewritten within the clock's granularity, or with its time restored, is served stale); sharing the store
    with the downloader's threads behind a mutex (the workers hand their results back when they are done).
  - Tests: `a_reload_reads_the_lists_that_changed_only` (`tests/reload.rs`), `a_downloaded_list_is_read_once`
    (`tests/lists.rs`), `lists::tests` and `config::tests::a_list_named_twice_in_a_stage_is_held_once` (`src`),
    `published_lists_read_apart_and_merged_answer_as_read_together` (`dedens-plugins/tests/blocklist.rs`), fuzz
    `names_read_once`. Numbers in `docs/benchmarks.md`.

- D121 (amends D46, D64, D119; builds on D47, D107) A panic ends one task, a listener loop that ends starts again, and a
  thread whose runtime panics ends the process (audit S6). compio already catches and hides a task's panic, so the
  loss was narrower than written: a listener loop that ended, and the runtime.
  - Tasks and listeners (`serve/isolate.rs`): each task runs under `catch_unwind` (`Origin::spawn`, and `guard_async` for the
    whole turn of a UDP datagram); a panic is logged with listener, peer and location, counted by
    `dedensd_task_panics_total{listener}` and never propagated. A panic hook sends uncaught ones to `tracing`, and the
    log is limited per listener to one a second, with `suppressed`. A query gives back its place on its connection
    when it panics. Each listener runs under `supervise`: it starts again after 10 ms, doubling to 5 s, from 10 ms
    after a minute of service (a crash loop pays the pause, a rare panic does not), logged and counted by
    `dedensd_listener_restarts_total{listener}`. Sockets and endpoints are kept, so a restart rebinds nothing: bind
    errors stay start errors. Unwinding stays (no `panic = "abort"`). The catch is a future of its own (`Marked`,
    `futures-util`'s `catch_unwind`), not an `async fn`: two nested ones held a spawned task three times, a forwarded
    query's 23 KiB for 8, moved and allocated whole on each spawn (`docs/benchmarks.md`, "Where the time goes at the
    common rate").
  - Runtime or driver panic (`poll_with` on `EBADR`: completions lost): the process logs it and exits 1, for systemd or
    Kubernetes. A new runtime on the same sockets is rejected: D107 keeps the old ring, whose in-flight receives would
    take datagrams of sockets still in their `SO_REUSEPORT` group, a share of queries lost with no sign.
  - Open (`docs/TODECIDE.md`): a panic inside a compio-quic worker is hidden in compio's task; bare `spawn`s in
    `dedens-net`. Rejected: forking compio.
  - Tests: `serve/mod.rs` (65 queries panic on one connection, the 66th is answered; a listener panics and answers again;
    100 restarts under load, Linux), `serve/isolate.rs`. Cost: `hit_guarded` equals `hit` (0 allocations), `bench udp` within
    noise (`docs/benchmarks.md`); not measured on `io_uring`.

- D122 (amends D42, D44, D55, D66, D104, D107, D115; amended by D128, D211, D215, D216) `dedensd` drops root once its sockets are bound, from the audit (S5): a
  server started as root to bind :53, :443 and :853 kept root while it parsed hostile input.
  - Configuration: top-level `user:` (a name or a numeric id, number or string) and `group:` (the same; only with
    `user`). Linux only: `PR_SET_NO_NEW_PRIVS` and the `/proc/PID/status` that the checks read are Linux's, and
    nothing else is tested; elsewhere either key is refused when the file is read, `validate` included. The target is
    resolved before any socket is bound, so a name that does not exist, a `user` or a group that is root, or a numeric
    uid with no passwd entry and no `group` ends the start at once.
  - Order (`src/privileges/mod.rs`, called from `src/lib.rs`): after the sockets are bound and the keys, lists and
    certificates of the start are read, before the first thread starts (a second thread is refused: `NO_NEW_PRIVS` is
    inherited by the threads started after it): `initgroups` (the groups that list the user, plus `group`; none for
    a numeric id with no entry), `setgid`, `setuid`. Then the real, effective and saved ids are read back, no group
    is root, `setuid(0)` and `setgid(0)` must fail, `PR_SET_NO_NEW_PRIVS` is set and read back, and `CapPrm`,
    `CapEff` and `CapAmb` of `/proc/self/status` must be 0, or the start ends; a status that cannot be read ends it
    too (2026-11-20: it passed the checks unread). The kernel clears them on `setuid`
    from root, `AmbientCapabilities=CAP_NET_BIND_SERVICE` included, the sockets being bound already.
  - Root without `user`: a warning, not a refusal (containers, development). Not root with `user`: refused, naming
    the uid, unless it is the user and the group already running (real, effective and saved ids all the same: a
    saved id of root is a way back and is refused): nothing is dropped, `NO_NEW_PRIVS` is set, the kept capabilities
    are logged.
  - Read again as the user: right after the drop the start reads the configuration, and the files it names, once
    more as the user; a file it cannot read ends the start with a message naming `user:`, not the first reload. It
    reads as a reload does, after the read as root (D120, D55): each file opened as the user, a list parsed again
    only if it changed, the caches kept, and what was read as root replaced, not kept beside it (with a fresh store,
    each list was parsed twice and both sets kept for the life of the process).
  - Reload (D55) runs as the user: the certificate and key (D66), the files of `blocklist` and `hosts` stages,
    `upstream_ca`, the saved downloads (D104) must be readable by it. The recommended key is `root:<group>` 0640 with
    `<group>` the user's group, which D115 accepts quietly (as PostgreSQL does a root-owned key: as the user, when it
    is in the group); others stay refused. A file it cannot read fails the reload, the old configuration keeps
    serving (D55, D115). A change of `user` or `group` at reload is warned and ignored, as `listen`: `Fixed` in
    `src/reload.rs`; it compares what is written, so `user: 990` for `user: dedens` warns too.
  - Downloads directory (D104): with `downloads.urls`, a missing `dir` is made before the drop (parents included,
    0755 whatever the umask: a parent made 0700 under `UMask=0077` shut the user out), its last directory given to the user by `lchown`; an existing one is never touched (a `dir` that names
    `/etc` must not be given away), and after the drop the user must be able to create a file in it, or the start ends
    with the `chown` to run. A `urls` added at reload needs a `dir` writable by the user already. The directories of
    the root files used, `dir` and `state_dir`, are made the same way, but one not writable is only warned of (D128).
    Moving a server from root to `user`: `chown -R` its `/var/cache/dedensd` and `/var/lib/dedensd`; the saved
    copies are 0666 less the umask (`UMask=0077` makes them root's alone).
  - io_uring (D107): the rings are made after the drop; with `kernel.io_uring_disabled=1` the user must be in
    `kernel.io_uring_group`, or the threads serve on `poll`, warned at start.
  - Rejected: dropping capabilities only (`CAP_NET_BIND_SERVICE` kept: uid 0 still owns and reads every file, and
    the `prctl` keep-caps sequence is more to get wrong than `setuid`); `chroot` (the process needs `/etc`, the
    certificates and the lists, and the reload must read the real ones; the unit's `ProtectSystem` does it without
    copies); refusing root without `user` (breaks containers); a privileged helper that passes the sockets (a second
    process; socket activation does it with no code: `docs/TODECIDE.md`); `user` off Linux (nothing there is tested).
  - Open (`docs/TODECIDE.md`): the systemd unit, and Kubernetes `securityContext`.
- D123 (amends D48, D51, D63; builds on D107, D121; amended by D236) Replies to UDP queries go through a queue and
  one sender a socket, the tasks answering on it drop from four to one, and the `io_uring` flags of D51 stay (audit
  P2, P12). Each of D48's tasks waited for its reply to go out before receiving again, so each reply cost its own
  `io_uring_enter`. Now `Outbox` (`serve/udp.rs`), made with the socket beside its supervised loop so a restart
  (D121) keeps it, takes the replies, made at once or after upstream, in a bounded queue (64) that `send_replies`,
  one more future of the socket's task, sends from, up to 64 at once: the replies of one turn of the runtime go out
  in one submission, when they go on the ring (below).
  A task whose reply finds the queue full waits, so nothing grows. The reply buffers move with the replies (D63: a
  task's buffer is no longer owned by its send) and come back as spare ones, at most 64 of 1232 bytes: a socket
  holds at most 1 + 64 queued + 64 sending buffers, 129 × 1232 B ≈ 159 KB a thread, of which 79 KB stay after a
  burst.
  - Measured (VPS, Linux 6.12, one server core, five rounds, base and tree alternating; `docs/benchmarks.md`): with
    64 queued, cache hits over UDP 192.4k queries/s median against 163.1k-172.0k for the base over four sessions,
    `io_uring_enter` a query 0.255 → 0.016; forwarding within noise (37.4k against 35.5k-36.0k, 0.082 enters); TCP and
    forwarding over TCP unchanged, no query lost. 256 queued gave UDP +11-17% (0.006 enters) and forwarding +10-17%
    (0.066). Two tasks serve as well as four with the queue (1, 2, 4: 197k, 194k, 190k medians over UDP, 39.5k-41.3k
    forwarding, within noise): a receive no longer waits on a send, so two are kept, not one, for a query that takes long.
  - Why 64, not 256: under a flood on one port the average latency of a second port on the same core rises from
    0.1-0.4 ms to 0.5-1.3 ms with 64 queued, 1.2-2.1 ms with 256 (D107's scenario, `two-sockets`: its reply waits
    behind up to that many of the flood's in one submission); no query is lost. 64 keeps most of the UDP gain and a
    quarter of the memory; the forwarding gain of 256 is given up for the latency of a port beside a flooded one. 16
    gives the latency back (0.2-0.3 ms) and most of the UDP gain too (180k).
  - Rejected: a detached task for each reply (`spawn`), on the measurement alone: 0.033 enters a query over UDP, no
    gain forwarding (every reply allocates a task, as the queue allocates a `FuturesUnordered` one, and compio a
    cell for each send).
  - Rejected: `SINGLE_ISSUER` with `DEFER_TASKRUN`, with or without `COOP_TASKRUN` (D51 measured again): within
    noise of `COOP_TASKRUN` in all four modes, no fewer enters; so no `EINVAL` fallback to write, and the flags
    stay unconditional (D107). Measured again on the final code (2 tasks, 64 queued, five rounds): medians within 0.6% in every mode, and
    `tcp` 0.0045 → 0.0083 enters a query with `DEFER_TASKRUN`, the other modes equal (`docs/benchmarks.md`).
  - Rejected: `SQPOLL` (D51 again): on the server's core the rates halve; on a core of its own it gains over one core
    but spins it, and two serving threads on the same two cores (D42) gain more in every mode: it loses at equal cores.
  - A reply goes out at once, by one non-blocking `sendto` (`Udp::try_send_to`), while no send is in flight on the
    ring (the replies queued together, by one `sendmmsg`: D236); on `WouldBlock` it goes on the ring, with the
    replies queued behind it until those sends end. On the ring, a lone reply's completion ended the runtime's next
    wait at once: two `io_uring_enter` and two turns a wake-up at a low rate, where Unbound makes one `sendto`. With it the queue is a `VecDeque` and two wakers, not `flume`: a
    reply queued by the sender's own task wakes no one, and one task answers a socket, not two (D48). Measured (VPS,
    five rounds, `docs/benchmarks.md`, "Where the time goes at the common rate"): cache hits at the common rate,
    1 core, 21.3 → 18.1 µs a query in `forward`'s second pass (Unbound 18.3), 22.3 → 18.2 in `udp` (17.5); at
    saturation, the compare harness, 1 core `udp` 84.3k → 92.4k, the rest within noise; this decision's harness,
    `udp` 196.0k → 225.9k, `forward` within noise, the second socket of `two-sockets` 0.52-0.55 → 0.42-0.48 ms on
    average, no query lost.
  - Tests: `serve/udp.rs` (`a_full_outbox_makes_the_next_reply_wait`, `queued_replies_are_all_sent_and_their_buffers_reused`,
    `a_failed_send_costs_only_its_reply`, `a_new_sender_sends_what_the_last_one_left_queued`,
    `a_lone_reply_goes_out_at_once`, `replies_a_full_socket_refuses_go_out_on_the_ring`).
- D135 (builds on D86, D107) Loom tries every interleaving of the threads of the reload wake-up (`Current`) and of the
  query flights (`Flights`), the two places where `dedensd`'s threads share state by a protocol of their own. D86's
  and D107's tests run real threads, which pass whenever the scheduler misses the bad order; loom runs each order.
  - `src/sync/mod.rs` names the types of those two: std's and `flume::bounded(1)` in the server (the same types
    re-exported, so no change of behaviour or cost), loom's under `--cfg dedens_loom`. The cfg is `dedens_loom`, not
    `loom`: `--cfg loom` also switches tokio, `event-listener` and `concurrent-queue` in the dependencies. `loom` is
    a dev-dependency under that cfg and `unexpected_cfgs` declares it; the tests that run sockets and a runtime
    are left out under it, and a build of the binary under it fails on purpose.
  - The slot, the channel of one message of the wake-up and of a flight's response, is `sync/loom_slot.rs` under the
    cfg: a loom `Mutex` around the message and the waker. So the tests prove the protocol of `Current` and `Flights`
    given a slot that holds one message, wakes its receiver and closes with either end; not flume's internals.
    Rejected: flume itself under loom, whose atomics and locks loom cannot see, so no interleaving of it would be
    tried; `loom::sync::Notify` and `mpsc`, which have no `Future` to receive from, so no query could wait on them
    as it does in `serve/upstream.rs`. The `Arc<[u8]>` of a response stays std's: loom's `Arc` has no `From<&[T]>`.
  - What the threads run is the server's own code: `Current::newer` (the generation check of `Thread::pipeline`) and
    `Flights::enter` (the join and rejoin of `fetch`) were moved out of `serve/` for it.
  - `just loom` lints the loom-only code with clippy, then runs the `loom_tests` modules beside the code under
    `[profile.loom]` (release without LTO, with assertions on: a build in seconds), in its own `target/loom` as the
    cfg rebuilds the dependencies. The preemption bound is four (`sync::model`): unbounded, the tests of `Flights`
    run past a minute, and the whole run takes 1.1 s at a bound of 3, 7.4 s at 4, 43 s at 5. It is outside
    `just check`; the `loom` job of `.github/workflows/deep.yml` runs it on pull requests (30 minutes at most),
    informational as `mutants.yml` is (D103). `loom_slot.rs` is excluded from `just mutants`: only the cfg builds it.
  - Not modelled: `budget.rs` and `rrl.rs`, where each update is one atomic read-modify-write that sequential tests
    cover, and loom's atomics have no `update` or `try_update`.
- D136 (amends D113) A Server Cookie's hash is compared with `subtle`'s `ConstantTimeEq`, not a hand-written fold of
  XORs: the fold was constant-time only as long as the optimizer kept it so, `subtle` puts a barrier in its way.
  `subtle` (BSD-3-Clause, no dependencies) is no new crate in the build: rustls already pulls it. Other comparisons
  stay `==`: the Client Cookie of a response (`dedens-net`'s exchange) is checked against a value an off-path forger
  never sees the timing of, an ODoH key id is public, and AEAD tags are checked inside `hpke` and `aes-gcm`.
- D137 (builds on D22, D43) Rejected: a read lock for the cache's hits. The shard's `Mutex` stays; the 8 threads on
  one name that took 364 ns a hit against 78.6 ns on one stay as they are (`docs/benchmarks.md`, "Read lock").
  - Tried: a `std::sync::RwLock` per shard; a hit takes it for reading and writes two atomics of its entry,
    `freq: AtomicU8` (stored only below `MAX_FREQ`) and `prefetched: AtomicBool` (the hit that wins the swap asks
    for the prefetch, so one per stored response as D43 has it); an insert, `mark` and `fail` take it for writing.
  - Why not: 30 rounds of 300 samples, `before` and `after` alternated on an Apple M5 and a 6-vCPU Linux VPS, the
    medians of 4 and 8 threads on one name moved 1-20% while the rounds of one binary range 3-5x, and `after`
    won 15-22 of 30 paired rounds: not beyond the spread, the rule the step set. A read lock still writes its lock
    word, so the cache line moves between the cores as the mutex's did. One thread is within the spread too (the
    cost the rule bounded). `dedensd` on three cores answering one name over UDP: 365 k/s against 391 k/s, rounds
    280-414 k/s: nothing seen. A store while 7 threads hit its shard (`insert_under_hits`): faster on the M5,
    slower on Linux.
  - Kept: the `insert_under_hits` bench and `tests/cache.rs` `racing_hits_ask_one_prefetch_per_response`, which
    holds D43's one prefetch per response under racing threads; both pass on the mutex.
  - Open: a read path that writes no shared line (per-core copies, a lock-free read), and the shard count from
    `threads`: `docs/TODECIDE.md`.

- D96 (amends D43, D55; builds on D47, D56, D77, D115, D124) Prewarm: a cache stage's `prewarm: {entries, file, types}`
  names the questions kept answered in the cache with no client asking, so a client's first query for one is a hit
  and stays one past its TTL. `prewarm` sits beside `dedens_cache::Config` in the stage (`CacheFile`), not in it, so a
  reload that changes only the list keeps the cache (D55 replaces a cache whose settings change); serde's `flatten`
  ignores `deny_unknown_fields`, so a map takes the keys no field reads and the stage says `unknown field` itself.
  - Names: `entries`, then `file`, one name a line, read as D56 reads a plain blocklist line
    (`dedens_plugins::host_names`); `*.name` is refused, a wildcard cannot be asked. `types` is any of A and AAAA, both
    by default, and not empty. At most 1000 names (`MAX_PREWARM_NAMES`, a bound as D115's: each name is up to four
    questions and a schedule entry). The arithmetic: 1000 names, 2 types, and DO as well when validating make 4000
    questions; at the default `min_ttl` of 60 s and `prefetch_percent` 10, each is asked every 54 s, 74 a second. With
    16 in flight that holds while the upstream answers within about 200 ms (800 a second at 20 ms, 320 at 50 ms); a
    longer list or a slower upstream falls behind, and an entry then expires and is asked as a client's is. A `file` that does not read fails the read, so a reload leaves the running
    pipeline (D55). No `urls`: a download is a blocklist's (D57), and a name list a download feeds to the resolver is
    an attack surface for nothing. A prewarm with no forward stage after the cache is refused: nothing could ask.
  - Questions: the pipeline carries them (`Pipeline::with_prewarm`): each name and type without DO, and again with DO
    when a forward stage validates (D77), so that a later client with DO hits too and the entry keeps its verdict (AD
    on the hit); CD stays clear (D43's key holds DO and CD). `Pipeline::prewarm(warm, now)` runs the stages as a
    client's query goes: a stage before the cache answering the name (blocklist, hosts) is `Local`, nothing to
    keep; a fresh entry is `Fresh(at)`, with the time to ask again; else the forward stage's `Upstream`, as a prefetch
    (`Purpose::Prefetch`): no reply, and a failure is not held (RFC 9520 §3.2: the hold is for a failure a client's
    query met; no client asked). The query is the server's own: no access list, rate limit or cookie. It goes over
    UDP, as a client's does, and falls back to TCP on a truncated answer (`Warm::TRANSPORT` is the one place that
    says so: the in-flight key of D86 holds the transport). It spends a share of the validator's allowance of its
    own (D117: the share of the unspecified address, `OWN`), so that a long list cannot starve the clients' shares,
    nor they it; a question that share sheds is `Warmth::Shed`, asked again a second on. A name the stages cannot
    ask is `Warmth::Unaskable`, nothing to keep, as `Local`. The slot of the thread's upstream queries (D47) is taken
    before the pipeline is asked, so that a question left unasked spends no unit.
  - Freshness: `Cache::refresh` says when the entry reaches `prefetch_percent` of its TTL left (the TTL the cache
    keeps, after D124's `min_ttl` and `max_ttl`, negative answers too), when it expires, and whether it is bogus,
    read with no metrics and no use: a prewarm lookup is no client's hit, and S3-FIFO's counts are the clients'. The
    name is asked at the earlier of that time and 2 s (`MARGIN`) before the expiry, the second the clock ticks in
    being the grain (D43): a TTL of 10 s or less at 10% would otherwise be asked at its expiry, and the first client
    after it would wait. No entry is served stale (D22) for want of a client, down to a TTL of 3 s; under that the
    schedule never goes faster than once a second. `Pipeline::warm_until` reads the same time with no allowance
    spent, to check that a query's answer was kept. A bogus entry (D77) is not kept: only a client's query stores it
    (a prefetch's bogus verdict leaves the entry it refreshes), for 60 s; it is `error`, retried as a failure.
  - Schedule (`apps/dedensd/src/serve/prewarm.rs`): one task, on serving thread 0, the cache being shared, so a name
    is asked once whatever the threads. At most 16 queries in flight, of the thread's 1024 upstream queries (D47): a
    list of thousands leaves the rest to clients. A query counts `ok`
    when the cache holds a good answer after it, `error` when not (none, a SERVFAIL, a bogus one), in
    `dedensd_prewarm_queries_total{result}`. A failure is asked again after 1 minute, doubling up to the cache's
    `failure_max` (RFC 9520 §3.2: 5 minutes at most). The task sleeps until the next name is due, or a reload (D107)
    wakes it, and takes the reload wake-up in the place of the thread's `follow` task, so that a server with no
    prewarm wakes no task each second; full, it waits for an end. A name taken out and listed again while its query
    is in flight is a new entry: the end of the old query is not heard.
  - Reload: the new pipeline's names are taken at once. While the cache stays (`Arc::ptr_eq`), the schedule of names
    still listed stays (no burst per SIGHUP), new names are asked, removed ones dropped; a replaced cache is empty,
    so every name is asked again and the answers of queries begun for the old one are not heard.
  - Tests: `crates/dedens-server/tests/prewarm.rs` (sans-IO, with the captured signed zones: the DO and the non-DO
    hits, AD, blocklist before cache, failure not held); `apps/dedensd/tests/prewarm.rs` (a loopback upstream counting
    queries, D89: asked once before any client, hit past the TTL, a reload asking the new name alone, a blocked name
    never asked, the refusal); `crates/dedens-sim/tests/serving.rs` (D182: refresh before expiry and the retry
    backoff on simulated time, `dedensd::simulated` running the prewarm task); the schedule's reload in
    `serve/prewarm.rs`'s own tests, `simulated` having no reload. The real-clock `dedensd` tests prove a hit
    with a query with RD clear (D46: fresh data or REFUSED, never upstream), not the upstream's count, which comes
    before the store. They cannot validate to a good verdict: the captured signatures have expired, so AD is
    checked at the pipeline, and the shed test (the own share at one unit) counts questions only.
  - Rejected: a plugin of D54 (it needs the cache and the upstream, which a plugin has not); asking only when an
    entry has expired (the first client after it waits); counting prewarm lookups as hits; one task per thread
    (every thread asking each name).


- D184 (amends D27, D31, D77; builds on D50, D86, D111, D114, D133) `dedensd` asks a plain server over UDP with
  `0x20` (draft-vixie-dnsext-dns0x20 §5.1): each letter of the question goes in a random case, which the response's
  question must repeat, else the response is dropped as one of another ID is (D27) and the wait goes on (§5.5).
  An off-path forger guessed the ID and the socket, 16 + 8 bits (D50); it now guesses one bit more per letter
  (`example.com`: 10). Cookies (RFC 7873) win more, but only with a server that sends one.
  - Where: `Upstream::random_case`, a plain server over UDP alone. A connection is beyond an off-path forger,
    and TLS, QUIC, HTTPS, Oblivious DoH (D185) and DNSCrypt authenticate the server: there the bits would buy nothing and a server that
    lowercases the question would cost a timeout.
  - Bits: `Client::random_case`, 32 bytes from the randomness the IDs come from (D27, D114), one draw a server
    asked; the exchange owns no randomness (D31). The simulator's client draws them from its host's `rng`, as its
    IDs, so a run stays one per seed (D133), and its upstream copies the question as asked.
  - Case: the exchange checks the echo byte for byte (D31), then writes the question's name back in the case it
    was given before it hands the response out (§5.4), so the names compressed against it, the answer's owners as a
    rule, read in that case too: the client's in the reply and the cache, the validator's for its questions. A
    flight's follower (D86) gets the lead's bytes in that case, never the lead's random one. A name the server
    writes in full keeps the server's case, the random one if it copied it there: RFC 4343 compares names in any
    case and the cache keys them so; Unbound lowercases the question alone too (`pkt_dname_tolower`).
    `Pipeline::receive` still checks the question in any case (D111): the case sent is the transport's.
  - A server that does not copy the case: each try times out, then the next server is asked, then SERVFAIL;
    the exchange fails with `Failure::CaseMismatch` when the dropped responses were all it got, which
    `dedensd_upstream_case_mismatches_total` counts (2026-11-20: they were debug-logged alone, the operator blind
    to a server that folds the case or a forger at work); `random_case: false` in the forward stage (on by default) asks it in the client's case. Per stage, not per
    server: a server is an address and a way (`Via`), and a stage of its own takes one that answers otherwise.
    Rejected: a fallback as Unbound's (`use-caps-for-id`, off by default; on a mismatch it asks every server
    again without `0x20` and takes the answer when all agree, `iq->caps_fallback` in `iterator/iterator.c`, with a
    `caps-exempt` list), the draft's §6.4: a forger that sends a mismatch would turn it on, and it holds a state a
    question; the resolvers a forwarder asks copy the question (§6.1), and a mismatch is more likely a forgery.
    Rejected too: off by default, as the library (D27): the lowercasing servers of §6.2 are authoritative ones a
    recursive resolver asks, not the resolvers `dedensd` forwards to.
  - Cost: a 32-byte draw from the IDs' buffer, a copy of the question's name and its write back, a query; forwarding
    over UDP under `just bench-dnsperf` within the noise, the tree winning 6 of 12 paired rounds (`docs/benchmarks.md`,
    "`0x20`").
  - Tests: `crates/dedens-net/tests/exchange.rs` (`random_case_gives_the_response_back_in_the_case_asked`, the
    answer's owner compressed against the question), `crates/dedens-server/tests/stages.rs`
    (`random_case_is_for_a_plain_server_over_udp`), `apps/dedensd/src/serve/upstream.rs`
    (`a_server_that_changes_the_case_is_dropped_unless_random_case_is_off`, a loopback server sending the
    captured case back), `crates/dedens-sim/tests/forged.rs` (`Flaw::Case`, the question in the other case and
    all else right, taken without `0x20` and dropped with it).
- D186 (amends D41, D47, D77, D117; builds on D43, D45, D96, D106, D113, D182) A validating forward stage's query that
  the global allowance (D77) refuses waits for it on its serving thread, then is shed as before if it still has none:
  past the allowance the saturation runs of the comparison (D183, `dnssec` mode) were void, every query beyond it
  answered SERVFAIL at once, where TelltaleDNS and Unbound queue and answer late.
  - Step: `Pipeline::query` returns `Step::Park(Parked)`, the query's `Upstream` boxed as for `Step::Upstream`, its
    share's unit kept (D117). The driver asks `Pipeline::unpark(parked, now)` again, which takes a unit of the
    allowance alone and gives the `Upstream` to send, or gives up with `Pipeline::shed(parked, now, out)`, which
    gives the share's unit back, counts `verdict="shed"` and writes the reply. The sans-IO core holds no queue and
    no timer (D41): the bucket refills at each second of `now` (D106), so the driver knows when to ask.
  - Wait: `Parked::wait()`, the cache stage's client response timer when it has one (D45: its stale data is then the
    reply, RFC 8767 §5), else `Parked::WAIT`, 1800 ms, the same default: under the 2 s after which a stub asks
    again, so the wait does not outlive the client's interest. Counted from the query's step.
  - Line: `dedensd` keeps one line a thread (`dedens_server::Parking`, FIFO), at most `PARKED` (512) waiting,
    each holding its place of the 1024 upstream queries (D47): half of them, so that half are left to queries
    that ask; a thread's half of 10 000 units a second admits 512 cold validations (3 or 4 units each since D75's
    shortcut) in under half a second, well within the wait. The newest past the line is shed at once. Only the
    first of the line asks the allowance, as it comes first and then at each second of the thread's clock (one
    timer of the thread's `Io`, D182, no polling); a query given up wakes the next. A query the allowance admits
    while the line is not empty gives its unit back and goes behind it (`Pipeline::defer`): first come, first
    served. Every transport goes through `serve::start` and `upstream::answer` (UDP's loop and DNSCrypt's step
    too), so all wait the same way.
  - Not parked: a network over its share (D117) is shed at once and takes no place (a flood of one network must
    not fill the line of the others); a prefetch, a stale refresh (D43) and a prewarm (D96) refused by the
    allowance are not made, as before: their client has its reply, and a place is a client's. The questions of
    a validation under way still shed it when the allowance is in debt (D106): it already took its unit.
  - Metrics: `dedens_validations_parked_total` counts the queries that waited; `verdict="shed"` stays the
    queries shed, now past the line or the wait.
  - Rejected: a queue in the pipeline (a timer and a waker in the sans-IO core, shared by every thread); a ready
    time on the step (the bucket's second is the answer, and the line already orders who asks); waiting as long
    as the upstream patience (D45, 3 s by default: past the stub's retry, the wait would answer a client that
    left); parking a share's overflow (one network would then hold places of all).
  - Tests: `crates/dedens-server/tests/dnssec.rs` (`limits::parking`), `crates/dedens-server/src/park.rs`,
    `apps/dedensd/src/serve/upstream.rs` (`a_query_past_the_allowance_waits_and_is_asked_once_it_refills`,
    `a_query_past_the_line_is_shed_at_once_and_one_waiting_too_long_once_its_time_is_up`),
    `crates/dedens-sim/tests/dnssec.rs` (`a_burst_past_the_allowance_waits_and_what_waits_too_long_is_shed`),
    `a_query_that_waits_for_the_allowance_is_counted_parked` of `crates/dedens-server/tests/metrics.rs`.
- D128 (amends D54, D104, D122, D126, D127; amended by D200) The `tlds` stage answers, with no upstream query, the special-use top-level domains and those
  not in the root zone: `type: tlds`, `dedens_plugins::TopLevel` over a `dedens_roots::Tlds`. Its table,
  `SPECIAL`, holds each special-use TLD of IANA's list with what item 4 of its RFC asks of a caching server:
  `localhost` and its subnames the loopback addresses to A, AAAA and ANY (one RRset, RFC 8482 §4.1), no data to
  other types and classes, AA set (RFC 6761 §6.3); `invalid` (§6.4), `test` (§6.2), `local` (RFC 6762 §22.1)
  and `onion` (RFC 7686 §2, a MUST) NXDOMAIN, DO or not; `example` (RFC 6761 §6.5), `alt` (RFC 9476 §2),
  `internal` (no RFC: ICANN reserved it for private use in 2024) and `arpa` as any TLD, as their RFCs ask not to
  treat them as special. These rows hold in every class: the RFCs name the names, not a class, and an `onion`
  query in CH or ANY must not leave either. Any other TLD of class IN is in the root zone when the list holds it
  `active`; other classes go on (`version.bind` in CH is no TLD of the root): else a query without DO is NXDOMAIN,
  one with DO passed on (no proof could come with the denial, and a validating client would take it for bogus), so
  `example`, `alt` and `internal`, `reserved`, get the NXDOMAIN the root would give. A test checks that every
  special-use TLD of the bundled list has a row: a new one in a fresh list is answered as its status says, and
  `dedensd` warns of it. The stage's NXDOMAIN carry no SOA and AA is clear: it holds no zone, and a SOA would be
  invented. The cost (RFC 2308 §5): no cache downstream keeps them, so a stub or a forwarder in front asks again
  each time, a lookup in memory here; `dedensd`'s own cache stage comes after. A name of one's own network under
  `internal` or `test` comes from a stage before it, as a hosts stage. It goes before a cache stage, as hosts and
  blocklist do (D64). `dedensd_tlds_answers_total{kind}` counts its answers, `special_use` or `unknown`. No EDE comes with
  them: none of RFC 8914 says a policy's answer for a name that exists nowhere (15 Blocked and 17 Filtered say the
  name exists). Rejected: NXDOMAIN for `example`, `alt` and a special-use TLD of no known use whatever DO (the RFCs ask the
  first two be resolved normally, and a DO client cannot check the denial); a SOA of the root in the NXDOMAIN (it
  would claim a zone's authority for a policy).

  `dedensd` keeps the root's files fresh, from `roots:` (`off`, or the URLs of `tlds` and `anchors`, IANA's by
  default; the signature is the anchors' URL in `.p7s`). It fetches only what serves: the TLD list when a `tlds`
  stage is in the pipeline, the anchors when a validating forward stage has no `trust_anchors`. They join D104's
  downloads: same thread, `refresh_minutes`, loopback-testable over HTTP, the leftover sweep. The TLD list is a
  cache, kept in `downloads.dir` named by its URL (`tlds-<hash>.json`, its ETag beside it: a 304 keeps it, and
  a new URL never gets another's ETag); it is read by `Tlds::read` before it is saved, so a short or broken one
  never replaces the copy, and handed to the reload that follows. A saved copy that does not read is warned of, the
  bundled list serves, and its ETag is removed so the next refresh fetches it whole; one IANA generated before the
  bundled one is not used either, the newer of the two serves. The anchors are state: the
  pair is fetched whole each refresh (10 KB, no ETag), checked by `TrustAnchors::verified` (D127) with the signing
  time of the anchors kept as the floor (the bundled one with none), so a replayed older pair is refused (RFC 9718
  §3). Of a pair that verifies, `dedensd` keeps one file, `root-anchors` in `state_dir` (default
  `/var/lib/dedensd`, systemd's `StateDirectory`), written atomically (D104): `dedens_dnssec::RootAnchors`, a
  versioned text of every key with its validity and the signing time, as unbound-anchor keeps its own. It is
  written when its keys or time change; the same keys signed again advance the floor and reload nothing. A start
  and a reload read it without the signature, as trusted as `state_dir`: no file is the bundled anchors; one that
  cannot be read or parsed refuses the start (D115) and, at a reload, leaves the anchors in use, warned of. The
  validators trust the keys valid at the load; each refresh compares those valid then, so a key that ends or
  starts within a kept file reloads without a restart. A kept file with no key valid at the load has every key
  trusted, dates ignored, warned of at each load: a wrong clock is likelier than ICANN ending every key, and
  refusing would stop a server a clock set back, as `RootAnchors` was read from a verified pair; the next refresh
  brings the keys of now. Root files are read at start as the starting user, then
  again as `user` once dropped (D122), a regular file of a capped length only (32 MiB for the list, 64 KiB for the
  anchors), the file itself never a symbolic link (`O_NOFOLLOW`; the directories above it are the operator's, as
  `downloads.dir` is). The drop makes the directories of the root files used for `user`,
  as `downloads.dir` (D122); one that cannot be made or written is warned of at each load and not fetched into:
  the copy there, or the bundled one, serves, and the server starts. A validator's tag is its anchor set itself
  (`TrustAnchors`'s canonical text, negative anchors included), whatever its source: a new set builds a fresh
  validator, whose keys are proven again, and flushes the caches behind it (D77); the same set kept keeps both. A
  TLD list older than 30 days by its `meta.generated` (`dedens_plugins::MAX_LIST_AGE`) has the stage pass on a
  TLD outside it instead of NXDOMAIN, as it may since have been delegated: `dedensd` warns of it at each load, per
  `tlds` stage, `dedensd_tlds_stale_total` counts those passed on. `dedensd_roots_age_seconds{file}`, `tlds` or `anchors`, is
  the age of the copy in use, since IANA generated the list or ICANN signed the anchors, set at each refresh: the anchors' from the kept
  file, whose signing time a pair signed again advances. A list generated in the future is 0 seconds old. The
  bundled copies age: 30 days after `just roots` a server with `roots: off`, or IANA out of reach, passes on the
  TLDs outside the list; a container without a volume for `state_dir` (and `downloads.dir`) starts again from the
  bundled anchors' floor and list. No test compares the real clock with the bundled list's age: the stage takes
  a clock, and `dedensd`'s tests fetch the captured list with its `meta.generated` edited to now. The
  Landlock plan must let `downloads.dir` and `state_dir` be written. Rejected: keeping the signed pair and
  verifying it at each load (the signing certificate expires, a crash between two renames splits the pair, and
  the bundled anchors would replace newer ones); the floor in memory only, or in the cache directory (a restart, or
  a cache cleared, would accept a replayed pair); an ETag for the anchors (a 304 on the XML says nothing of the
  signature); refusing a start for a root directory that cannot be written (`roots` is on by default, the bundled
  copies serve); separate settings of refresh (one schedule, one thread).
- D191 (builds on D188, D190, D192, D193, D194; amended by D196, D197) The recursive resolver's iteration,
  `dedens_resolver::Resolution` (recursive step 04): one client question from the closest delegation known down the
  referrals to the answer (RFC 1034 §5.3.3), sans-IO, one query in flight.
  - Driving: `Resolution::start(question, Arc<Caches>, now, limits)` refuses a question it cannot resolve
    (`Unsupported`: ANY and the other QTYPEs and meta types, RRSIG, part of the `RRset` it covers (D176), a class
    other than IN); `step(now, rng)` gives `Next::Send(&Query)` or `Next::Done(&Resolved)`, the same query again
    until `receive(Reply, now)` takes its reply. `Query { question, server, zone, marks, timeout }` is typed: the
    transport (D190's `Authoritative::query`) owns the wire, the ID, DO, `0x20`, TC then TCP and the EDNS fallback,
    and matches the response to the query. `Reply` is `Response { message, seen, rtt }` (the matched response, the
    server's `Marks` seen, D190's `Response::rtt`), `Undecodable` (matched, but not a message: the next server,
    nothing remembered, as Unbound's `process_response`), `Timeout`, `ServerError` (D190's `ServerError`:
    unreachable, forged, TCP failing) or `LocalError` (D190's `LocalError`). The plan's `Send` is named `Query`:
    `Send` would shadow `std::marker::Send`; its `Outcome` is `Resolved`, beside the scrubber's. Time is a
    `Duration` of any origin; the caches get its seconds.
  - `Caches { rrsets, infra, roots, tlds }`: the start is the cache's answer (a rank that may answer, D193) or CNAME,
    else the closest zone at or above the name, strictly above for a DS (the parent's, RFC 4035 §3.1.4.1, Unbound's
    `processInitRequest`), whose NS `RRset` is cached with an address cached for one of its servers (any rank: glue
    serves to reach a server), else the TLD's servers of `dedens-roots` when `tlds` is set, else the root hints
    (D126).
  - Every response goes through `scrub` (D192), its `Outcome` alone deciding the next move: `Answer` ends the task,
    `Cname` restarts at its target, `Referral` goes down, `NoData`, `NxDomain` and `YxDomain` end the task, and
    `Signatures`, `NoSoa`, `Lame` and `Unusable` have the next server asked. A DS referred to the name asked is not
    followed: the child has no DS, the referral's proof is the validator's (step 10).
  - Infra cache: a response the scrubber reads as serving the question (all outcomes but `Signatures`, `NoSoa`,
    `Lame` and `Unusable`) credits the server its round trip, the transport's `rtt`: the time since `step` gave the
    query counts waits, the TCP retry and the EDNS fallback. A response after the query moved to TCP (truncated,
    BADCOOKIE twice, a case mismatch: `Response::moved`) carries no `rtt` (`Reply::Response { rtt: None }`): its
    time is the connection's and the response's size, not the UDP time `Query::timeout` estimates, so it clears the
    server's timeouts and merges its marks (`InfraCache::answered`) but leaves its RTO as it was. `Lame` marks the
    server lame for the zone. `Timeout` and `ServerError` back the server off (RTO doubled, skipped after three,
    D194). REFUSED, SERVFAIL and any other unusable response leave it as it was, as Unbound's `THROWAWAY`
    (`iter_resptype.c`) and BIND's `add_bad`, per fetch: the infra cache is keyed by address alone, and a back-off
    would let three REFUSED for one zone shut a server out of all of them. `LocalError` is ours: the server is not
    touched.
  - Caching: every `RRset` of `Scrubbed::ranked` at the scrubber's rank (D192, D193); the referral's NS as of the
    resolution's start when the delegation asked came from the cache, else now (Unbound's `store_rrsets`, D193).
    Negative answers are cached by D199's entries. An address that came as glue keeps the glue's rank when answered
    (D193's pin), so a later client question for it is asked again.
  - Servers: the first `servers` names of a referral's NS `RRset`; each name's addresses are its glue, else those
    cached; `InfraCache::select` draws among those not tried (and those timed out, D196). When none is left, a
    server without an address, drawn at random with the resolution's `rng`, is looked up, A then AAAA, by a
    sub-resolution on the same stack sharing the limits; its result is memoised by its question for the whole
    resolution, but for a bound reached (`depth`, `targets`, `servers`, time), which is the place's, not the name's:
    asked from another it may resolve. A lookup whose closest delegation or referral is a zone an ancestor on the
    stack is waiting on ends at once, its name given no address (the loop of a zone reachable only through itself
    costs one query per name), which leaves an address the name's A lookup found. An A lookup ending NXDOMAIN skips
    the name's AAAA.
  - Addresses: an address at one of the special-purpose ranges below (RFC 6890's, but for those named after the
    list) is not asked unless `Resolution::asking_local_addresses` (`Recurse::asking_local_addresses`,
    `dedensd`'s `recurse` switch `query_local_addresses`, default false; the resolution's, not `Limits`' (counts)
    or the caches', which a reload keeps while the switch changes): loopback (127/8, `::1`), "this network" (0/8,
    `::`), private (10/8, 172.16/12, 192.168/16, fc00::/7), shared (100.64/10), link-local (169.254/16, fe80::/10),
    IETF protocol assignments (192.0.0/24), benchmarking (198.18/15), multicast (224/4, ff00::/8), reserved
    (240/4), broadcast, and of IPv6 also: every IPv4-mapped address (`::ffff:0:0/96`, a public IPv4 too, as
    Unbound's `do-not-query-localhost`: the same host would take two infra entries, and a `V6ONLY` socket cannot
    reach it), the deprecated site-local `fec0::/10`, the IPv4-compatible `::/96`, the local-use NAT64
    `64:ff9b:1::/48` (RFC 8215, not globally reachable, the embedded IPv4's place depends on the prefix length of
    RFC 6052 §2.2), and a well-known NAT64 (`64:ff9b::/96`) or 6to4 (`2002::/16`) address embedding one of the
    IPv4 ranges above (RFC 6052 §3.1 has a NAT64 gateway refuse them, but a zone can still aim the resolver at
    one that does not). A NAT64 or 6to4 address embedding a global IPv4 is asked, and so is every range of RFC
    6890 not listed, on purpose: documentation (192.0.2/24, 198.51.100/24, 203.0.113/24, `2001:db8::/32`), the
    IPv6 protocol assignments `2001::/23` (Teredo `2001::/32` included) and the discard prefix `100::/64` aim at
    no host of ours, nor at its network. A zone's glue, a name's addresses or a delegation cached could otherwise
    aim the resolver at its own host, its network or many hosts (SSRF, amplification). Every address enters
    through `Delegation::add`, which drops those; a cached delegation with no address left to ask is skipped for
    the TLD's or root hints. This goes beyond Unbound's `do-not-query-localhost` (on by default: loopback, "this
    network" and `::ffff:0:0/96` only; its `private-address` hides private addresses from answers, not from
    queries) on purpose: `dedensd` is a public resolver, and no stub zones exist yet (a stub zone is how Unbound
    reaches an internal server). Cost: an internal server reached through a public
    delegation, or authorities on a test's own host, need the switch. Config load refuses `root_hints` none of
    whose addresses is asked unless the switch is on: every query would fail, and SERVFAIL would be the only sign.
  - Limits (`Limits`, each a field with its number, a test in `tests/iteration.rs` reaching its default):
    `queries` 32 per client question, its sub-resolutions included, Unbound's `max-sent-count` (BIND 50): the cap
    of what a client costs; `restarts` 11, Unbound's and BIND's `max-query-restarts`, every CNAME hop counted, from
    the cache or a response, a DNAME and the CNAME synthesized from it one hop, as the scrubber's `MAX_CHAIN`;
    `referrals` 30, below Unbound's `MAX_REFERRAL_COUNT` 130 and above hickory's 24: the captures' deepest follows
    4; `depth` 4 sub-resolutions waiting on one another, Unbound's `target-fetch-policy` (BIND
    `max-recursion-depth` 7); `servers` 13 addresses asked and NS names used per delegation, BIND's
    `max-delegation-servers`, no address looked up once 13 were asked; `targets` 5 server names looked up
    per delegation, a name's A and its AAAA counting as one, after Unbound's `MAX_TARGET_NX` 5 (NXNSAttack,
    CVE-2020-12662), which counts NXDOMAIN lookups per client question, and its `MAX_DP_TARGET_COUNT` 16 per
    delegation, checked `>`: 17 fetch rounds, each of one or more names, a name's A and AAAA in one round
    (`target_count_increase` runs once for each round; BIND counts them within its 13). Counted by lookup, a delegation of three names without glue, two failing to
    resolve, spent the bound before the AAAA of the one that worked and failed on a silent IPv4 server: the bound
    is on names, not on queries, which `queries` caps (up to 10 lookups, 5 names, for names whose A does not
    answer NXDOMAIN; one A for each name denied, the AAAA skipped, so the NXNSAttack of D189's simulation costs
    what it did; the AAAA is free only after an A that was counted: a name whose A the resolution found from an
    earlier lookup counts, and is bound, at its AAAA);
    `MAX_ADDRESSES` 100 addresses known per delegation, not per server name, glue, lookups and cache together,
    Unbound's `delegpt_max_addr` (the scrubber keeps 100 glue records already), the servers shunned (D197) not
    counted, so that a bogus answer does not take an address from the retry: an answer of thousands costs the draw
    no more (one name with 100 addresses fills it, as in Unbound); `time` 4.5 s, a stub's 5 s (glibc
    `RES_TIMEOUT`) less the SERVFAIL's way back. `queries`, `restarts`, `referrals` and `time` end the resolution;
    `servers`, `targets` and `depth` end the branch, the delegation asked trying its other servers, and are
    reported if the question fails.
  - Failure: SERVFAIL with `Failure::info_code` (RFC 8914 §4), from what the servers of the delegation that failed
    did: a limit, or every query timing out, 22 No Reachable Authority; server or local errors and no response, 23
    Network Error; responses, none usable (lame, refusing, failing, undecodable), 0 Other Error. Each limit reached
    is a `debug!` naming it and a count in `dedens_resolver_limits_total{limit}` (D30); each query, referral,
    restart and unused response a `debug!`.
  - Tests: each capture of `testdata/recursion/` (D188) but the RRSIG question's resolves to its captured answer
    through `Authorities`, sending exactly the captured questions but validation's (DS, DNSKEY, priming), one
    server per question: the infra cache marks lame every other address for each zone, so the draw falls on the
    server the capture followed; the test harness is the transport (UDP, TCP after TC). The defaults are reached on
    referrals built from the captured ones, every query timing out, or captured responses changed; each change is
    written in its test. Three names without glue, two with no address and one with only an AAAA, reach that AAAA
    whatever the order they are drawn in, and a bound of one name takes a name's A and its AAAA.
  - Not here: the stage and its transport binding (08), DNSSEC (10), QNAME minimisation (11, D198), negative
    caching (D199), a last resort to the root when a cached delegation fails.
- D192 (builds on D188) The recursive resolver scrubs each response before anything reads it:
  `dedens_resolver::scrub(response, question, zone)`, a pure function, keeps what a server asked as authoritative for
  `zone` may say (RFC 2181 §6.1, RFC 5452 §6) and sorts it into an `Outcome`: `Answer`, `Signatures` (the answer
  to an RRSIG question), `Cname` (a chain the zone cannot finish), `Referral { child, ns, proof, glue }`,
  `NoData { soa, denials }`, `NxDomain { chain, soa, denials }`, `YxDomain { chain }`, `NoSoa` (a negative answer
  without its SOA: no negative TTL, so not cached, RFC 2308 §5), `Lame` or `Unusable(why)`. A negative outcome
  holds its SOA, not an `Option`: one without is `NoSoa`. Each record dropped is returned with its section, index
  and `Reason`, for the iteration to log and count; those kept, but `Signatures`' records, are grouped into
  `RRsets` (D193), each with the RRSIGs covering it and its `Rank`, what `RrsetCache::insert` takes
  (`Scrubbed::ranked`; `Scrubbed::records` lists them one by one). A signature shares its `RRset`'s owner and
  section, so its rank: the scrubber pairs them, not the cache. `Rank` is one type, in `rank.rs`, the scrubber's
  output and the cache's input. The rules, as Unbound's `iterator/iter_scrub.c` (`scrub_normalize`,
  `scrub_sanitize`) and `iter_resptype.c` (`response_type_from_server`) have them, but for the deviations below:
  - unusable, nothing kept: QR unset or an opcode other than QUERY, TC set (asked again over TCP, RFC 7766 §5), a
    code other than NOERROR, NXDOMAIN and YXDOMAIN, a YXDOMAIN without the DNAME that makes it, not exactly the
    question (name, type, class), the name outside `zone`;
  - every section: a record of another class, or owned outside `zone`, is dropped (RFC 2181 §6.1); so is one of a
    type `dedens-proto` decodes whose RDATA does not parse (decoded `Opaque`, D9), and a DNAME whose target is
    compressed or no name (RFC 6672 §2.5), or whose owner has an answer DNAME to another target (a singleton type,
    §2.4; Unbound's `scrub_normalize` rejects the response), with the CNAME the server made of it: `Malformed`
    (Unbound dfc00271d drops
    A and AAAA of the wrong size; every typed type here, as the cache would serve them); so is one of a QTYPE, meta
    type or QCLASS (RFC 6895 §3.1, §3.2), `NotData`, which no `RRset` holds: nothing kept is lost in grouping;
  - AA: only authoritative data from the zone's servers is trusted (RFC 2181 §5.4.1). A response without AA that
    is not a referral is `Lame`, NXDOMAIN and NODATA included, RA set or not; a response referring nowhere below
    `zone` (an NS `RRset` of the zone itself, above it or a sibling, and nothing else) is `Lame` whatever AA says
    (RFC 4697 §2.2);
  - a referral (NOERROR, no SOA and no answer within `zone`, AA or not): the first NS owner strictly below `zone` and
    at or above the name (RFC 1034 §4.3.2 step 3b) is the child; its NS records are kept, any other NS `RRset`
    dropped (a sibling, the zone itself, a second one); its DS, or the NSEC and NSEC3 proving none (RFC 4035
    §3.1.4); as glue, the A and AAAA records at its name servers' names within `zone`, the parent's to give, sibling
    glue too (as Unbound's `harden-glue`), not only within the child: a parent that may redirect the child may give
    its addresses. A DS question answered by a referral to the name asked, with the DS at it, is answered by that DS
    (RFC 4035 §3.1.4.1, Unbound 6cb75924d): the DS is the parent's, the child would deny it;
  - an answer: from the name, a DNAME above it then the records of the type asked then a CNAME at it (RFC 1034
    §4.3.2 step 3a, RFC 6672 §2.2), hop after hop; a DNAME's CNAME is synthesised (RFC 6672 §3.4), unsigned, and the
    server's kept only when it is the same; a qtype of CNAME is answered by the synthesised CNAME (RFC 6672 §2.3). A
    chain leaving `zone`, or ending without data in a NOERROR, is `Cname { target }`: the zone's servers say nothing
    past it, and the target is asked again, also when it is within the zone (a NODATA there costs one more query);
    answer records off the chain are dropped. A DNAME whose synthesis passes 255 bytes ends the chain in
    `YxDomain`, the answer of RFC 6672 §2.2, whatever the code the server gave. An RRSIG question's answer, the
    RRSIG records at the chain's end, is `Signatures { chain, records }`: an RRSIG is no `RRset` of its own but
    part of the one it covers (D176, RFC 4035 §2.2), so the resolver answers with them and no cache takes them;
    `ranked` and `records` hold the chain alone, and grouping loses nothing;
  - a negative answer keeps one SOA at or above the chain's end and the NSEC and NSEC3 records (RFC 2308 §2, RFC
    4035 §3.1.3); an answer keeps its NSEC and NSEC3 records (wildcard proofs). NS records beside an answer or a
    negative answer are dropped (Unbound's `iter-scrub-promiscuous`, CVE-2025-11411), and every other type of the
    authority section; an NSEC whose next name is outside `zone` is dropped (Unbound's `sanitize_nsec_is_overreach`);
  - additional: only the A and AAAA records at the names of the NS records kept (a referral or an NS answer);
  - an RRSIG stays with the `RRset` it covers, in its section, or is dropped.
  Bounds, Unbound's defaults (`util/config_file.c`): `MAX_NS` = 20 NS or DS records an `RRset` (`iter-scrub-ns`);
  `MAX_CHAIN` = 11 CNAME and DNAME hops (`iter-scrub-cname`); `MAX_SIGNATURES` = 8 RRSIGs an `RRset`
  (`iter-scrub-rrsig`); `MAX_GLUE` = 100 addresses (`iter-scrub-glue-count`); past each, the rest is dropped.
  Ranks (RFC 2181 §5.4.1, as Unbound's `get_rrset_trust`): the records of the answer section at the name asked and
  at the owner of its first record (a DNAME above it) answer authoritative, the rest of the chain answer
  non-authoritative (AA covers the first owner, RFC 1035 §4.1.1), the authority section authority authoritative, the
  additional additional authoritative. A referral's NS and proof are authority non-authoritative, its glue additional
  non-authoritative, whatever AA says; the DS of a referral answering a DS question answer authoritative, AA or not:
  the parent holds it as authoritative data (RFC 4035 §2.3). No rank is that of a non-authoritative answer, which is
  `Lame`: answer non-authoritative means the chain past its first owner only. Deviations from Unbound, and why:
  every response without AA but a referral is `Lame` (Unbound's `response_type_from_server` accepts an answer, an
  NXDOMAIN or a NODATA without AA, ranked non-authoritative, and calls it lame only with RA set, `REC_LAME`; it reads
  NS records without AA in the answer section to an NS or ANY question as a referral): no answer is trusted from a
  server not authoritative for it, and a non-authoritative answer with RA clear is a stale copy or a forwarder
  answering, which a cache must not rank beside the zone's data. The cost: a misconfigured server answering its zone
  without AA is lame, and the iteration tries the next server, failing the zone if every server does so. A NOERROR
  whose DNAME synthesis is too long is `YxDomain` (Unbound fails it as a scrub error): the zone said what RFC 6672
  §2.2 makes of it; an NS `RRset` of the zone itself without SOA and without answer is `Lame` even with AA (Unbound
  reads an AA one as an answer): it delegates to itself, nothing to cache; a referral's ranks ignore AA (Unbound
  ranks an AA referral's NS authority authoritative): a parent is not authoritative for the child's NS; the DS of
  a referral answering a DS question is answer authoritative without AA (Unbound moves it to the answer section,
  where `get_rrset_trust` ranks it `rrset_trust_ans_noAA`): the parent holds the DS `RRset` as authoritative data
  (RFC 4035 §2.3), as in its AA answer to the same question; an RRSIG question's signatures are answered, not
  cached (Unbound's `msgparse.c` keeps them as an `RRset` of type RRSIG, which it caches): an RRSIG is part of
  the `RRset` it covers (D176). Forwarding
  is not scrubbed: an upstream resolver answers for every zone, so no zone bounds it; and forwarded data never enters
  the recursive resolver's `RRset` cache (MaginotDNS, USENIX Security 2023: a server both forwarder and resolver let
  its forwarded answers, checked against no zone, poison the cache its recursion reads). Rejected:
  editing the message in place as Unbound does (a decoded message borrows its bytes; the caller gets the drops);
  `Message::referral`, which checks no zone; an RRSIG question's answer `Unusable` (the resolver could not answer
  one), or an `Answer` whose RRSIGs grouping drops; glue only within the child (refuses sibling glue the parent holds);
  trusting the server's CNAME beside a DNAME; following a chain out of the zone (Kaminsky, RFC 5452 §6); keeping an
  answer without AA ranked lower, as Unbound (a cache would hold data no zone's server vouched for; reopened if real
  captures show servers answering their zones without AA, `docs/TODECIDE.md`).
- D193 (amends D116; amended by D199; builds on D22, D124) The recursive resolver's `RRset` cache, `dedens_resolver::RrsetCache`
  (recursive step 06), in the new crate `dedens-resolver`:
  - Key and value. An `RRset` (RFC 2181 §5) under its owner name lowered (RFC 4343), type and class; the value an
    `Arc<Rrset>` (records and the RRSIGs covering them, owned), its rank, the validator's verdict
    (`dedens_cache::Checked`: unchecked, secure, insecure, bogus) and its expiry. The value is an enum (D199 adds negative
    answers and failures held), so every kind of entry shares the key space. `Rrset::group` builds the `RRsets` of a section, each
    record finding its `RRset` by hash and each RDATA its duplicate by hash (work linear in the records but for the
    sort of each `RRset`, memory linear): the QTYPEs, meta types and QCLASSes dropped (RFC 6895 §3.1, §3.2),
    duplicates dropped, names in RDATA compared in any case, the RDATA sorted by its bytes with ASCII letters folded
    so that the same data compares equal whatever order and case it came in, the TTL the smallest of the records and
    their signatures (RFC 2181 §5.2); equality is the data, not the TTL. RDATA that folds the same but differs (TXT
    strings, signatures, differing in case only) stays apart, and a run of it is compared by hash: an attacker's
    4096 case variants of one TXT string cost no quadratic work.
  - Ranks (RFC 2181 §5.4.1), least trusted first: additional non-authoritative (referral glue), authority
    non-authoritative (referral NS), additional authoritative, answer non-authoritative (the chain of an authoritative
    answer past its first owner, never a response without AA, which is lame, D192), authority authoritative,
    answer authoritative. The RFC's last bullet puts three of them at one level; they are split as Unbound's
    `rrset_trust` does (`util/data/packed_rrset.h`): authoritative first, authority over additional. No zone-data ranks:
    the resolver holds no zone. Secure data is trusted above every rank (the RFC's closing paragraph). Step 05's
    scrubber ranks what it keeps: `insert` takes its `Scrubbed::ranked` `RRsets`, in the bailiwick of the server they
    came from, and trusts the rank given. `get` returns any rank: only answer-section data (answer non-authoritative or
    authoritative) may answer a client (RFC 2181 §5.4.1), which `Ranked` says and its caller checks; the rest serves
    the resolution, authority authoritative included and proved secure too: the parent's NSEC or NSEC3 at a cut does not
    answer `child. NSEC`. A DS of a referral to the name asked is answer authoritative (`Rank`), so it answers a DS
    question; a DS of a referral to another name is no answer, and the validator asks for the DS it judges (answer
    rank), so none is held secure at an authority rank to answer from (Unbound's rrset path would serve one,
    `dns_cache_lookup`).
  - Replacement, Unbound's `need_to_update_rrset` (`services/cache/rrset.c`): an expired entry gives way to anything;
    more trusted data replaces, except data equal to bogus data that is not itself secure (it would lengthen the
    bogus data's life, RFC 4035 §4.7); other data of equal trust replaces (the last heard of); the same data of equal
    trust keeps the entry and its running time; less trusted data does not replace, unless the entry is bogus and
    the data other and not bogus. `insert` says which (`Inserted::Stored`, `Verdict`, `Kept`) with what the cache
    holds after. An `RRset` refused (`NotCached`) leaves the entry of its key as it was, where a refused response ends
    the response cache's: the trust of the entry decides alone.
  - Verdicts. The validator (step 10) records one by inserting the `RRset` again with it, at the rank it holds: the same
    data held unchecked, fresh, takes the verdict whatever the ranks, at the greater of the two unless pinned as glue
    (below), and lives the least of its time left and the verdict's lifetime (`Inserted::Verdict`); data already checked
    takes no other verdict but through the replacement rules. Unbound updates in place too (`rrset_update_sec_status`),
    but sets the TTL the validator gives on types other than NS, which may lengthen it. Before caching a secure `RRset`
    the validator lowers its TTL to the RRSIG's Original TTL and the time left to its Signature Expiration
    (`Rrset::cap_ttl`, RFC 4035 §5.3.3): secure lifetimes have no floor, so it is never kept past its signature.
    `Checked` has no indeterminate: the validator records none, and the `RRset` stays unchecked (as D77 caches none).
  - Ghost domain names (Jiang et al., NDSS 2012): a delegation is renewed from its parent only once expired. An NS
    `RRset` replacing one not expired lives no longer than the time it had left, whatever the verdicts: Unbound does
    so since CVE-2026-40622 (8d8fa4226), but lets secure data replacing data not secure, and data replacing bogus
    data, live their own TTL; stricter here, one rule, the cost a delegation asked for again sooner (tested on a
    secure NS `RRset` replacing a bogus one). An A or AAAA `RRset` replacing referral glue, or a verdict on it, with
    more trust and not secure, is pinned: it keeps the glue's rank and lives no longer than the glue had left, so
    that an answer does not keep a deleted domain's servers alive through their addresses, as Unbound since
    CVE-2026-42955 (13ec8d0f2). One predicate (`Cached::pins`) decides both. Stricter than Unbound, which pins only
    when it shortens the TTL and raises the rank on a verdict (`rrset_update_sec_status`): there an answer of a
    shorter TTL, or an insecure verdict (every answer of an unsigned zone gets one), lifts the address to answer
    rank, and the next answer of equal trust lives its own TTL. Here the pin holds whatever the TTL, which is
    shortened only when longer; the cost is an address asked for again sooner. A pinned `RRset` is ranked as glue,
    so it never answers a client from the `RRset` cache until it expires (`Ranked`); only the response cache serves the
    answer it came in, as in Unbound (`services/cache/dns.c:930`): step 08 must not expect it there. Step 04 inserts
    each NS `RRset` at the time its resolution started, not at its answer's, as Unbound's `qstarttime` since
    CVE-2022-30698 and CVE-2022-30699 (f6753a0f1): an NS `RRset` that expires during a resolution still counts as
    held, so that the answers of the servers it named do not renew it. Step 04 keeps Unbound's one exception
    (`!pside`, `dns.c:91`; the iterator passes `dp->has_parent_side_NS`): an answer from servers found through the
    parent's NS records, not the child's NS `RRset`, has its NS `RRset` inserted at its answer's time, so that a
    prefetch may update it (`dns.c:68`): no child NS `RRset` led there to protect.
  - TTLs: one source with the response cache, `dedens_cache::Config::lifetime` (D124): raised to `min_ttl` unless
    secure, capped by `max_ttl`, by the insecure cap when insecure and by `bogus_ttl` when bogus; TTL 0 is not
    cached (`NotCached::ZeroTtl`, RFC 1035 §3.2.1), a TTL past 2^31 - 1 was read as 0 (RFC 2181 §8). `RrsetCache::new`
    takes the response cache's `Config`, validated whole, its `capacity` included, and a capacity of its own. No
    stale data (RFC 8767): an expired entry holds its bytes until evicted or replaced.
  - Sizing (amends D116). The response cache's store is extracted from `Cache` as `dedens_cache::Store<V>`: the
    shards, their locks (held for one call, never across an `.await`), keyed SipHash, S3-FIFO and the byte budget,
    generic over a value that says its heap bytes (`Cost`); `SLOT_COST` is per value type (`Shard::<V>::SLOT_COST`),
    and the sizing rules of D116 (`capacity`, `shards`, `max_entry_bytes`, the derived entry limit, the longest key
    a tenth of a shard's share must hold) are one pair of functions both use. `Store::upsert` stores a value or
    changes the one held, and hands back what it lets go of to be dropped once the lock is released. The `RRset`
    cache holds `Store<Entry>`; an `RRset` over the entry limit is not cached (`NotCached::TooLarge`).
    `DEFAULT_CAPACITY` is 128 MiB, twice the response cache's 64 MiB, as Unbound's performance guide sets
    `rrset-cache-size` to twice `msg-cache-size` (its defaults are 4 MiB each, `util/config_file.c`); BIND bounds all
    its caches together by `max-cache-size`, 90 % of memory. An `RRset` a `Ranked` still holds after its eviction is the
    caller's, outside the budget.
  - What the budget counts: the bytes asked of the allocator, the `Arc`'s allocation, the owner name, the two RDATA
    slices and each RDATA (`tests/memory.rs` checks `Rrset::cost` against the allocator's
    count, and holds the count within 1.05 times the capacity on a referral churn). The allocator's rounding and
    headers are not counted, most on small allocations: a glue A `RRset` asks 128 bytes in four allocations (80, 20,
    24 and 4), which take 160 from macOS's malloc (16-byte quanta) and 192 from glibc's (an 8-byte header, 16-byte
    granules, 32 bytes at least), 1.25 and 1.5 times (computed from the allocators' rules, not measured). Rejected
    for now: one allocation for the RDATA and offsets into it, which needs
    `dedens-proto` to read RDATA borrowed from a buffer without decoding it again; revisit if a heap profile of a
    resolver shows the overhead.
  - Counters (feature `metrics`, D30): `dedens_resolver_rrset_lookups_total{outcome=hit|miss}`,
    `dedens_resolver_rrset_inserts_total{outcome=stored|verdict|kept}`, `dedens_resolver_rrset_evictions_total`.
  - Measured: `crates/dedens-bench/benches/rrset_cache.rs` (insert, replace, evict, hit, group, equality on case
    variants), and the response cache before and after the store's extraction, no change, in `docs/benchmarks.md`.
    The response cache's slot stays 272 bytes (`SLOT_COST`, a `const` assert on 64-bit targets): its `failures` count became a `u16` to undo
    the generic entry's padding. Fuzzed: `rrset_cache_insert`. Tests:
    `crates/dedens-resolver/tests/rrset_cache.rs`.
  - Rejected: a second S3-FIFO in the resolver (two evictions to keep right); moka or another cache crate (a
    dependency for what the store does, and no byte budget of our making); `dedens_dnssec::RrSet` as the value (its
    `Vec`s' capacity is not the bytes the budget sees, and it would make the cache depend on the validator); the
    RFC's three-way tie (glue would replace an authoritative additional section); zone-data ranks (no zones); a
    public `Rank::of(section, authoritative)` (an answer's section and AA do not rank it alone).
- D194 (amended by D199; builds on D116, D193) The recursive resolver's infra cache, `dedens_resolver::InfraCache` (recursive
  step 07): what the resolver knows of each authoritative server, and which one to ask next.
  - Per server address (IP and port): the round-trip time smoothed per RFC 6298 §2 (SRTT, RTTVAR, RTO = SRTT +
    4 RTTVAR, in ms), the timeouts in a row, the time of its next probe and its marks (`Marks`): EDNS
    (`Edns::Unknown`, `Supported`, `Unsupported { rejected, answered }` with the rcodes D190's carry), no `0x20`
    echo, TCP needed (BADCOOKIE twice over UDP: a truncation alone marks nothing, D190). Per address and zone
    (lowered, RFC 4343): lameness, with its own expiry. Unbound keys everything by (address, zone)
    (`services/cache/infra.c` `infra_lookup_nottl`); a server's time and marks are its own, so they are kept once whatever zones it serves, and
    only lameness, which is per zone (RFC 4697 §2.2.1), is keyed by zone. Cookies stay in the transport's jar
    (recursive step 03, per source and server, RFC 7873 §4.1), not here. A server the host has no address family
    for (IPv6 on a host without it) is a server unreachable like any: its failed query is a timeout here, so the
    server backs off and IPv4 ones are asked first (D199, D190).
  - Numbers, each an associated constant of `InfraCache`, against Unbound (and BIND where it differs):
    `UNKNOWN_TIMEOUT` 376 ms, Unbound's `UNKNOWN_SERVER_NICENESS` (`iterator/iterator.c`, RFC 6298 §2.1 says 1 s);
    `MIN_TIMEOUT` 50 ms, Unbound's `RTT_MIN_TIMEOUT` (`util/rtt.c`, RFC 6298 §2.4 says 1 s: a DNS answer is no TCP
    segment); `MAX_TIMEOUT` 120 s, Unbound's `RTT_MAX_TIMEOUT` (`util/rtt.c`) and RFC 6298 §2.5's 60 s or more;
    `BAND` 400 ms, Unbound's `RTT_BAND` (`iterator/iterator.h`); `TIMEOUT_LIMIT` 3 timeouts in a row, Unbound's
    `TIMEOUT_COUNT_MAX` (`services/cache/infra.h`) and BIND's `MAX_EDNS0_TIMEOUTS` (`lib/dns/resolver.c`);
    `SERVER_TTL` 900 s, Unbound's `infra-host-ttl` (`util/config_file.c`), BIND keeps an entry 60 s past its last use
    (`lib/dns/adb.c` `dns_adb_entrywindow`); `LAME_TTL` 1800 s, RFC 4697 §2.2.1's 30 minutes or more, Unbound 900 s
    (lameness lives with its host entry), BIND none (`lame-ttl` defaults to 0, the lame cache off).
  - Times: an answer sets the estimate (§2.2 the first, §2.3 the next); a timeout of a query sent with a timeout no
    less than the server's RTO doubles that timeout, at most `MAX_TIMEOUT` (§5.5, Unbound's `rtt_lost`), so queries
    in flight together back off once, and so does a timeout on an entry made anew since its query left (expired or
    evicted: Unbound's `infra_rtt_update` takes the timeout sent); the first answer after `TIMEOUT_LIMIT` timeouts starts the estimate anew
    (§5.7). BIND smooths 7/10 old and 3/10 new (`adb.c` `adjustsrtt`), unknown servers first by a random 1-31 µs:
    RFC 6298 gives the timeout too, which BIND takes elsewhere (800 ms, then backed off).
  - Choice, `select(servers, zone, remaining, now, rng)`: servers skipped (`TIMEOUT_LIMIT` timeouts in a row, until
    their probe time, now + their RTO rounded up to the second) and servers lame for the zone (unless every one left
    is, RFC 4697 §2.2.1) set aside, one is drawn at random (`CryptoRng`, RFC 5452 §4.4: the fastest alone is
    predictable) among those whose RTO is within `BAND` of the least; an unknown server's 376 ms puts it in the band
    of any server under 776 ms, so it is tried. None left: `None`, the iterator's failure. The timeout is the
    server's RTO, at most `remaining` (the resolution's time left, under D45's client timer). Unbound skips a server
    only once its RTO reaches `PROBE_MAXRTO` 12 s (`util/config_file.h`) and its probe delay is `(rto + 1999) / 1000`
    s; counting timeouts in a row skips a dead server at its third timeout, 3 s in from unknown. Unbound counts
    timeouts per query type (A, AAAA, other); one count here.
  - Marks, the transport's quirks (recursive step 03) as the resolver's own type, the recurse stage (step 08)
    turning one into the other, are merged into the entry, never cleared by a later answer: `Supported` is not
    downgraded by `Unsupported` (one answer without OPT proves nothing, RFC 6891 §7, Unbound's `infra_edns_update`), `Unknown`
    keeps what is held, no `0x20` and TCP stay set. They go with the entry: `SERVER_TTL` runs from its creation, not
    its last use, so a server fixed is asked plainly again within 15 minutes; the entry of a server backed off to
    `MAX_TIMEOUT`, renewed, keeps its times and probe, as Unbound's `infra_host` keeps them from
    `USEFUL_SERVER_TOP_TIMEOUT` (its `RTT_MAX_TIMEOUT`, 120 s) up. One backed off less is heard anew: its timeout,
    out of the band of a faster server, would leave it out for good, no query to it ever bringing it back.
  - Sizing (D116): one `dedens_cache::Store<Entry>` (D193) for both kinds of entry, a server's 20-byte key (kind,
    family, 16 address bytes, port) and a lame entry's with the zone's wire form, changed by `Store::upsert`;
    `Entry`'s `Cost` is 0, all of it inline in the slot. `new(capacity, shards)`; a server takes 260 bytes, slot
    and key, so `DEFAULT_CAPACITY` 4 MiB holds about 16,000 servers (measured: 16,128 once full, 64 shards),
    Unbound's default 10,000 hosts (`infra-cache-numhosts`); a test holds 10,000 in it.
  - Counters (feature `metrics`, D30): `dedens_resolver_infra_selections_total{outcome=chosen|none}`,
    `dedens_resolver_infra_evictions_total`. Tests: `crates/dedens-resolver/tests/infra_cache.rs`.
  - Rejected: Unbound's (address, zone) key for times and marks (a server is as slow for one zone as another, and
    13 root servers times every TLD would fill it); BIND's random initial time (no timeout from it); the fastest server
    always (RFC 5452 §4.4); a `480 s` blacklist, which Unbound's `BLACKLIST_PENALTY` is not: 480,000 ms added to a
    server's RTT for one query (`iterator/iterator.c`), the iterator's (step 04) to apply.
    Open: times per (address, zone) if a server is measured slow for one zone only (TODECIDE).
- D195 (amended by D197, D199, D200, D201; builds on D41, D86, D117, D190, D191, D193, D194) The recurse stage (recursive step 08): `dedensd` resolves
  from the root, `Stage::Recurse` behind the cache stage where a forwarder has a forward stage.
  - Shape: `dedens_server::Recurse` holds the resolver's caches (`Arc<Caches>`: RRsets D193, servers D194, the root
    and TLD hints D126), `Limits` (D191), the locally served zones and the client budget. Sans-IO as the rest of the
    pipeline: a miss returns `Step::Resolve(Box<Resolving>)`, which the driver steps (`Resolving::step(now, rng)`,
    `Turn::Send(&Query)` or `Turn::Done`), sending each query with D190's authoritative mode and handing back the
    reply, then `Pipeline::resolved` writes the client's reply through the forward path's `Finish`: stored in the
    cache stage, a failure held (D43) with stale data served if any, SERVFAIL with D191's EDE (22, 23, 0) else.
    The resolution takes the driver's clock (a `Duration`) and randomness at each step, which `Pipeline::query`
    (seconds, no randomness) has not: so the step returns and the driver resolves, as it forwards. One query of a
    resolution is in flight at a time (D191); `dedensd` draws a fresh `Entropy` (D190) for each step, and ends the
    resolution, its query unsent and withdrawn, when a step drew more than it holds (`Entropy::finish`: zeros past
    it). The thread draws them sixteen at a time from the system (`EntropyPool`, each byte handed out once, wiped
    behind): a `getrandom` call a step was 7% of a miss's kernel instructions (D201).
  - Replies: RD clear REFUSED with EDE 20 and ANY over UDP truncated (RFC 8482), as the forward stage; a type or
    class the resolver does not ask (RRSIG, meta types; not IN) NOTIMP and REFUSED. The answer is built from
    `Resolved`: chain and data in the answer section, the SOA in the authority section of NXDOMAIN and NODATA, the
    RRSIGs when the client set DO, each TTL bounded once: one fresh from a reply by the response cache's `lifetime`
    (D124: `min_ttl`, `max_ttl`, the insecure and bogus caps) of the cache stage before, so the cache and the reply
    agree, the RRset cache reading under the same `Config`; one from the RRset cache is its time left, bounded when
    stored, never raised again to `min_ttl` (a record served past its owner's TTL plus the floor). The cache stage
    stores the reply as it is (`Cache::insert_bounded`: capped, not floored). A negative answer lives min(SOA TTL,
    SOA MINIMUM), not floored to `min_ttl` as a forwarded one is (D124), and MINIMUM 0 is not cached: Unbound's
    `cache-min-negative-ttl` and BIND's `min-ncache-ttl` default to 0. AA clear, RA set.
  - Priming (RFC 8109 §3): when a resolution starts and the root's NS RRset is not in the RRset cache, the stage
    hands the driver a priming resolution of `. NS` too, one at a time per stage (an atomic flag, cleared when the
    priming ends either way), its queries paid by no client; the RRset cache keeps the answer for its TTL, and the
    next resolution after its expiry primes again (§3.1); `dedensd` logs what the priming came to
    (`Resolving::resolved`), a warning when it got no answer. Meanwhile resolutions go on from the hints: D191 asks the
    TLD hints for a TLD's servers, the root hints for the rest, so no client waits for the priming (§3's choice).
    The hints are the bundled ones (D126) unless `root_hints` names a `named.root`-style file (D201: the root of a
    private network, the bench's; the TLD hints are then not used either). D128 refreshes the TLD list and the
    root's trust anchors into `state_dir`, not `named.root`, so the step file's "refreshed copy" is not built
    (TODECIDE).
  - Locally served zones, class IN's, answered by the stage with AA and no query (another class goes on to the
    resolution, which refuses it): RFC 6303 §4's reverse zones (the RFC 1918
    ranges, 0, 127, 169.254, the TEST-NETs, 255.255.255.255, `::`, `::1`, `fe80::/10`, `fd00::/8`, the IPv6
    documentation prefix), each an empty zone per §3 (`SOA @ nobody.invalid. 1 3600 1200 604800 10800`, `NS`
    itself, TTL 10800: SOA and NS at the apex, NODATA for other types, NXDOMAIN below); `home.arpa` the same (RFC
    8375 §4 4.B) but its DS with DO resolved, so the insecure delegation proves; `resolver.arpa` NODATA for every
    name (RFC 9462 §6.4: no designated resolver known); `localhost` the loopback addresses for A and AAAA, NODATA else,
    its DS too, as no query goes out for it (RFC 6761 §6.3 item 4); `invalid` NXDOMAIN (§6.4) with the empty zone's
    SOA to cache it by (RFC 2308 §5), as Unbound's static zone. `local_zones.resolve` lists apexes to resolve
    instead (RFC 6303 §3's switch per zone); an apex not in the list, or listed twice, is a load error. Unbound's
    defaults (`services/localzone.c` `local_zone_enter_defaults`) less `test` and `onion`, which D128's `tlds`
    stage answers.
  - Shared queries (RFC 5452 §5): one query in flight per (server address, question) per thread, Unbound's mesh per
    thread (`services/mesh.c` `mesh_new_client`), not D86's process-wide flights: a thread's resolutions wait on its
    own query, no lock between threads. At most `WAITERS` 100 resolutions wait on one, BIND's
    `max-clients-per-query` default, the bound its `clients-per-query` 10 grows to (`lib/dns/resolver.c`
    `dns_resolver_createfetch`), past which BIND drops the client; past them a resolution here is shed as D117's and
    D186's (`Resolving::shed`): nothing sent, its query's unit given back, nothing counted as sent, SERVFAIL with EDE
    14 (Not Ready), counted by `dedensd_recurse_shed_total`. Taking the query as not sent and asking the next server
    instead would turn a hot question into a hundred queries to its other servers. The waiters take the reply with
    `Resolution::receive_shared`, which leaves the infra cache alone: the sender's `receive` judged the server once,
    and a timeout shared by a hundred would back it off a hundred times. A local error is shared too (D190's
    `NoSocket` comes at the deadline: each waiter sending again after it would wait its own timeout in turn). A waiter
    waits for the reply until its resolution ends (`Query::left`, so `Limits::time` holds), not its own estimate of
    the server's timeout: learnt meanwhile, it may be shorter than the sender's, and each waiter timing out would
    send the query again (`just sim` showed it). Past its end it takes a timeout, judging no server. The sender, or
    a waiter sending after its sender was cancelled, waits `Query::timeout` from then, within its resolution's end.
    A timeout cut short by the sender's own end, over UDP or TCP (a query moved to TCP may have its `TCP_TIMEOUT`
    fall on that end), or one that came after an ICMP error (`ServerError::Unreachable` with a send made, which
    waited for the deadline as a timeout: `Outcome::Unreachable`, `Reply::Unreachable`; no route, `sends` 0, comes at
    once and stays a `ServerError`), is not the server's: it is not shared, the waiters sending again
    with their own time, and `Resolution` judges no server for a timeout that comes as the resolution's time runs
    out.
  - Client budget (D117): each query a resolution sends costs its client network one unit of the stage's
    `client_share` (default 1000/s, burst 2000, as the forward stage's); one refused ends it, SERVFAIL with EDE 14
    (Not Ready), as validation's shed. The rate limit's exempt networks pay nothing. A query shared is paid as one
    sent: the unit is taken when the step gives the query, before the flight is known, and kept, which errs on the
    side of the budget; only a shed resolution, which waits on nothing, and a query withdrawn unsent get it back
    (`Resolving::shed`, `Resolving::withdraw`). A reload with the same budget
    keeps the buckets, as validation's (D117): a reload is no fresh burst.
  - Configuration: `type: recurse` with `limits` (D191's), `local_zones.resolve`,
    `client_share`, `rrset_cache_bytes` (default 128 MiB, D193) and `infra_cache_bytes` (default 4 MiB, D194). A
    pipeline forwards or recurses: both are a load error naming the two stages; a stage after a recurse stage is one
    (it answers every query), as after a forward stage. A reload with the same cache settings keeps the caches; one
    serving other zones locally flushes the cache stage before, which holds what they resolved to or were served.
    Each limit has a ceiling, the highest BIND or Unbound allows or uses, or BIND's default where BIND sets no
    maximum, a load error naming it past it, so no setting lets one question cost what neither would by default:
    `queries` 200 (BIND's `max-query-count` default, the queries of a client question, validation's included),
    `restarts` 255 (BIND's `max-query-restarts` range), `referrals` 130 (Unbound's `MAX_REFERRAL_COUNT`,
    `iterator/iterator.h`), `depth` 7 (BIND's `max-recursion-depth` default), `servers` 100
    (BIND's `max-delegation-servers` range), `targets` 16 (Unbound's `MAX_DP_TARGET_COUNT`), `time_ms` 30,000 (a
    client gives up well before, and a resolution holds one of the thread's upstream queries, D47, all along).
  - Descriptors: `dedensd` raises its soft `RLIMIT_NOFILE` to the hard limit at start, as BIND
    (`named_os_adjustnofile`) and Unbound (`checkrlimits`): a thread's authoritative mode holds up to 1056 sockets
    (D190). At start whatever the pipeline, since a reload may add a recurse stage. macOS refuses an unlimited soft
    limit, and one above `kern.maxfilesperproc`, with `EINVAL`, and its `setrlimit(2)` asks for `min(OPEN_MAX,
    hard)` instead: refused, the soft limit is raised to that, `OPEN_MAX` 10240, or kept where it is above already
    (`launchctl limit maxfiles`). The limit obtained is logged.
  - Metrics:
    `dedens_resolver_queries_total{outcome=answer|lame|unusable|undecodable|timeout|tcp_timeout|server_error|
    local_error}` (a shared reply counted once; `tcp_timeout` a query moved to TCP, D197);
    `dedensd_recurse_errors_total{error=no_socket|tcp_busy|ports_exhausted|local|forged|unreachable|tcp}`, D190's
    errors (`ports_exhausted` the bind's `AddrInUse`, `unreachable` the ICMP);
    `dedensd_recurse_shed_total`; gauges `dedensd_recurse_{rrset,infra}_cache_{entries,bytes}`, set by a
    resolution at most once a second of a thread's clock (reading them locks every shard of both caches: a sweep
    after each resolution cost 6% of a miss's user CPU, D201); D191's `dedens_resolver_limits_total{limit}`.
  - Left to later steps or open: no prefetch nor stale refresh with a recurse stage (the cache stage's refresh
    finds no forward stage and only replies), and `prewarm` needs a forward stage (TODECIDE); validation (step 10) is D197's, QNAME
    minimisation D198's, negative caching D199's; D199 adds the `aggressive_nsec` setting (default true).
  - Tests: `crates/dedens-server/tests/recurse.rs` (each capture of `testdata/recursion` through the pipeline, the
    cache stage answering it again; TTL bounds; DO; priming; the local zones; the budget),
    `crates/dedens-sim/tests/recurse.rs` (`dedensd`'s loop on the captured servers' simulated Internet: priming
    once, 100 identical questions sending each query once, and past the waiters on a silent server one query sent,
    one resolution shed, each reply within `Limits::time`), `apps/dedensd/tests/recurse.rs` (the local zones from
    the process only, where the step file asked for a capture resolved from the process: a process cannot reach the
    captured servers' addresses, so the capture is resolved in the simulation), the config tests in
    `apps/dedensd/src/config/recurse.rs`, the shared queries' unit tests in `apps/dedensd/src/serve/recurse.rs`
    (`asked`, a send given: the outcome handed over, a local error too, a waiter's wait past its own timeout and
    until its end, a timeout cut short not shared, the shed; `hand`: what was sent judges the server, what was
    shared does not, a shed ends), the shared reply and the timeout cut short in
    `crates/dedens-resolver/tests/iteration.rs`. The `serve_query` fuzz target answers through a recurse stage, its
    input every server's response.
  - Rejected: the resolution inside `Upstream` (its forward accessors would mean nothing for it); stepping it in
    `Pipeline::query` (no clock nor randomness there); D86's process-wide flights (a lock across threads); waiters
    without bound (one slow server holding every client).
- D197 (amends D188, D190, D191, D195; builds on D73, D75, D77, D86, D93, D114, D117, D128, D186, D193)
  DNSSEC validation in the recursive resolver (recursive step 10): the resolution judges its answer (RFC 4035 §5), each question of the
  validator iterated by the resolution itself.
  - Shape: `Resolution::validated(Validator, unix)`. When the client question ends `Answer`, `NoData` or
    `NxDomain`, `Resolved::message(question, true)` rebuilds the response (chain, data, SOA, and the `denials` the
    scrubber kept: NSEC, NSEC3 and their RRSIGs, now in `Resolved`) and `Validator::start` judges it; each
    `Next::Ask` (a DS or a DNSKEY) becomes the resolution's next question, iterated as the client's: same caches,
    servers, `restarts`, `referrals` and `time`, a DS asked of the parent (D191), a DNSKEY of the zone. Its outcome
    is handed back as a message (`answer(None)` for a failure: indeterminate). One state machine, one set of limits,
    sans-IO as D191; the server drives a validated resolution as any other.
  - Outcomes already judged are not judged again: every RRset `Secure` in the `RRset` cache gives a secure answer,
    `Secure` or `Insecure` an insecure one, any `Bogus` a bogus one, and one `Unchecked` (glue, a resolution without
    the validator, a referral's NS) has the whole answer validated. So an answer made of unsigned glue or additional
    data, or cached by a resolution that did not validate, is never taken for secure. A wildcard expansion (an RRSIG
    of fewer labels than its owner, every RRSIG's, RFC 4035 §5.3.4, `Rrset::expanded`: one junk signature does not
    make one) is not taken from the cache unless judged
    insecure or bogus: the cache holds no proof of it, so the authorities are asked (`docs/TODECIDE.md`). Without a
    validator (CD) a secure one is served unchecked, without AD, its proof missing.
  - Verdicts, each RRset's own (`Validation::verdict_of`, Unbound's `val_verify_rrset_entry` and
    `rrset_update_sec_status`): an answer's parts may be of other zones, so a CNAME from an unsigned or a bogus zone
    does not make its signed target insecure or bogus in the cache. A verdict is of the data judged, not of its
    owner and type (the scrubber may keep two sets of one owner and type, in the answer and the authority). The
    DS and DNSKEY sets the walk checked have theirs too (Unbound's `chain_blacklist`), and the sets the validator's
    questions fetched are written back as the answer's: a bogus key set is held for the bogus TTL, not its own.
    Each RRset, NSEC and NSEC3 (owned within the zone they prove for) included, is re-inserted with its verdict
    (D193's merge: the same data held unchecked takes it) and the time it has left: `Secure { ttl }`
    `Checked::Secure` capped to `ttl` (`Rrset::cap_ttl`: the signatures' validity, RFC 4035 §5.3.3), `Insecure`
    capped by D93, `Bogus` for the bogus TTL (D124). One without a verdict of its own (after a bogus one, or a
    CNAME a DNAME synthesized) stays as held. The answer served takes the response's verdict:
    `Bogus { ede }` fails `Failure::Bogus(code)`; `Indeterminate` and the verdicts a final answer cannot give
    (`Incomplete`, `Referral`) fail `Failure::Indeterminate(code)`. Both failures carry the validator's EDE (RFC
    8914 §4, D77). A CNAME synthesized from a DNAME is not cached at all (RFC 6672 §3.4 lets its TTL be 0): it is
    the DNAME's to give, and not signed.
  - A bogus answer is asked again of other servers, as Unbound's `val_blacklist`: each answer records the sets its
    response gave; the servers that gave a set bogus by itself, a DS, DNSKEY or denial the validator fetched first
    (what is below a bogus key set is bogus through it), else one of the answer (all that answered the client's
    question, not those that referred it, when none is), are left out of the delegation of the zone they were
    asked as servers of (a server of two zones still serves the other), the client's question asked anew, what the
    cache holds bogus not taken, at most 5 times (Unbound's `VAL_MAX_RESTART_COUNT`), its queries counted in
    `limits.validation` and the time in `time`. A bogus set no server gave came from the cache: held unchecked, it
    is asked again all the same, the cache passed over (Unbound's `val_blacklist` of an unknown origin); held bogus,
    it is the cache's settled verdict until it expires (RFC 4035 §4.7), not asked again, as Unbound's bad key
    cached leaves no restart. A set the validator fetched is written bogus before a retry, not only when none
    follows as Unbound's `key_cache_insert` waits on `val_can_restart`: the last attempt may fetch nothing (its
    servers shunned) and leave the set unchecked, to be fetched by the next resolution; a retry that does better
    writes the good set over it, and a resolution beside one still retrying takes the bogus verdict meanwhile. A
    spoofed or garbled response from one server, of the answer or of a key set, then does not make the answer bogus
    while another serves it right. The validations of the retries share one D75 budget, as Unbound keeps
    `num_validation_attempts` across `val_restart` (`Validator::restart`, the cost told cumulative), and its
    questions: a deep chain, whose walks ask more, gets fewer retries. None follows one that gave up on KeyTrap's
    failed signatures or spent the budget (signature verifications, NSEC3 hash blocks, as Unbound's
    `val_hash_attempts`) or the questions (`Validation::can_restart`). Out of servers, retries, budget or a bound,
    the answer is bogus with the first code. D86's key cache never holds a bogus key set: the
    `RRset` cache holds it, for the bogus TTL.
  - YXDOMAIN is judged as an answer: bogus unless the chain ends in a DNAME whose substitution makes a name longer
    than 255 bytes (RFC 6672 §2.2, `Chain::overflow`), that DNAME validated. RRSIG questions stay NOTIMP
    (D195); a query with CD, or not class IN, is resolved without the validator (RFC 4035 §3.2.2), and gets what the
    `RRset` cache holds as it is held: AD when every RRset is held secure (RFC 4035 §3.2.3, RFC 6840 §5.8), bogus
    data included (RFC 6840 §5.9), as Unbound. The reply follows the verdicts held (`Resolved::checked`), not
    whether the stage validates.
  - Bounds: `Limits::validation` 32, the queries all the validator's questions of one client question may send
    (`Limit::Validation`), beside `queries`, which counts the client's own: a validation needs about two per zone
    of the chain, and the client's 32 are not to be spent on it. Unbound gives each validator fetch its own
    `max-sent-count` within `MAX_GLOBAL_QUOTA` 200 (`iterator/iterator.h`): `limits.validation` is capped at 200
    too, and D195's "`queries`, validation's included" now reads: the client's queries. The validator's own
    bounds (D75: questions, depth, verification budget, KeyTrap's failed checks) hold as in a forward stage. A bound
    of the resolution reached while validating leaves the answer indeterminate: `Failure::Indeterminate` with EDE 5
    (DNSSEC Indeterminate, RFC 8914 §4.7), not the bound's EDE 22.
  - DS from the child (Unbound's `iter_ds_toolow` and `processDSNSFind`, `iterator/iter_utils.c`,
    `iterator/iterator.c`): a DS question answered NODATA with an SOA at or below the name was answered by the
    child (a server serving both sides): the NS of the name's parent are looked up (`Purpose::Cut`), then of its
    parent, up to the zone asked; an NS answer (not through a CNAME: an alias is no cut) or a referral for that name
    makes it the delegation the DS is asked of. Only a NODATA, an NXDOMAIN or a CNAME goes on up; a lookup that
    fails (no server answers, a bound) fails the DS question, which leaves the validation indeterminate, as
    `processDSNSFind`. Reaching the zone asked, the NODATA stands, as Unbound's: from the name's parent at once
    (`iter_dp_cangodown`). Each lookup is a sub-resolution under `depth` and the limits, one
    per label between the name and the zone asked, where Unbound stops at `MAX_DSNS_FIND_COUNT` 20: `queries`
    bounds them first.
  - With D198: each validator question and each cut's NS lookup is a task, minimised as the client's. D198's
    relaxed NXDOMAIN on a minimised name still asks the full name, where Unbound ends on a zone it expects signed:
    the full name's response is the one judged, its denial proven or bogus. D188's captures are a full-name
    iterator's, so the validation tests resolve with `Minimisation::Off`.
  - The recurse stage: `Recurse::validating(Validating)` as a forward stage (D77): AD on a secure answer (D114's
    `present`, signatures and denials cut to those that cover it), SERVFAIL with the EDE for a bogus one, no stale
    data in its place and no failure held (asked again, the `RRset` cache answers bogus without a query); an
    indeterminate one is a failure (D43). The allowance: a unit at the start (`admit`) of a question it resolves
    (one refused or not implemented costs none), then at each step what the validation grew by (questions,
    verifications, NSEC3 blocks, D106's `work`); past `per_query` indeterminate,
    the bucket in debt SERVFAIL with EDE 14, not parked (D186: a parked resolution would hold its state and
    queries; the client asks again). The share is the validation's (`DEFAULT_SHARE`, D117), the stage's
    `client_share` stays the queries'.
  - Configuration: a recurse stage takes `dnssec` (`validate` by default, where a forward stage's is `off`, D77:
    a resolver from the root is the one that tells a client what the Internet answers, as Unbound's and BIND's
    are by default, and has no upstream to leave the judgement to; `off` is written to leave it), `trust_anchors`
    and `insecure` as a forward stage (D77, D127, D128: the root's anchors from `state_dir`, fetched with `roots`
    on, bundled with it `off`, D200) and
    `limits.validation`. A reload validating the same way keeps the validator (its key cache, D86) and the caches;
    one validating otherwise flushes the `RRset` cache and the cache stage, which hold the old verdicts.
  - Deviations from the step file: no `start_referral` at each referral: the walk of the final answer asks the DS
    of every cut from the anchor down (D73's walk by labels, the key cache D86 keeping zones), so a stripped
    signature anywhere is bogus all the same, for one walk instead of two. The simulation's validated run (on
    D196's world) covers the captures of the tool's first run only, at its time: `dname` and `rrsig`, captured
    again a day on, hold zones signed anew whose signatures start after `example.com`'s end, and the world answers
    each question with the first response captured, so no one clock finds them all valid. The capture tool asks
    the DS of each label of the answer's owners below their zone, as the validator walks them (`dname`
    recaptured). The captures made for the validation's tests (`cname-to-signed`, `cname-signed`, `wildcard`,
    `wildcard-optout`) stay out of the `recursion` family: they took its time on GitHub's runners from 7.6 s to
    13.5 s and the crate past D133's budget, for shapes the iteration does not tell apart.
  - The default holds no test to the clock (D188): the captures' signatures end within days (`signed-com`'s, in 1 to 2
    days of its capture, the root's and the others' in 8 to 12; `just captures-expiry` says how many are left), so each test validating them
    runs at the capture's `captured_at` (the simulation's clock, `Validating::new`'s injected time), and `dedensd`'s
    tests on the real clock use a stage that validates nothing, `dnssec: off` written, or no capture at all.
    `just recapture-signed` makes them anew.
  - A query moved to TCP that times out there (`ServerError::TcpTimedOut`, `Reply::TcpTimeout`) has the next server
    asked, as a timeout, but leaves the server's timeout over UDP as it was, as Unbound's `serviced_tcp_callback`
    backs off only a query over TCP from the start: the server answered over UDP. A server whose TCP times out is
    asked again on each truncation (`docs/TODECIDE.md`).
  - Tests: `crates/dedens-resolver/tests/validation.rs` (every signed capture secure and cached so, every unsigned
    one insecure; a stripped signature, a changed DS, another zone's keys bogus; a KeyTrap-shaped DNSKEY set within
    the budget; a budget of one verification indeterminate; the validation's queries bounded, indeterminate; forged
    glue not the answer; an unvalidated cached answer validated; the DS from the child asked again of the parent,
    its cut lookup failing the question, and no cut sought for another type; a CNAME from an unsigned and from a
    bogus zone leaving its signed target's verdict its own; a wildcard expansion asked again, its proof kept; a
    forged YXDOMAIN bogus; a garbled answer from one server asked again of another, its retries within one budget,
    5 at most; a garbled DNSKEY asked again of another server, held bogus for the bogus TTL when all garble it; a
    server shunned in one zone only, one that referred not at all; a stripped answer cached unchecked fetched
    again; a junk RRSIG no expansion), `crates/dedens-dnssec/tests/validator.rs` (each RRset's own verdict, of its data,
    the walk's keys included, a denial owned outside its zone without one, the proof of a name beneath an insecure
    zone the zone's; a restart within what the validations before it left, none after KeyTrap's failed checks,
    by RRSIGs or DS digests; a YXDOMAIN without its DNAME bogus),
    `crates/dedens-resolver/tests/iteration.rs` and `crates/dedens-net/tests/authoritative.rs` (a TCP timeout
    leaving the server's timeout), `crates/dedens-server/tests/recurse.rs` (AD on each
    secure capture, from the cache stage
    too; bogus SERVFAIL EDE 10, asked again with no query; CD not validated, AD on data held secure, the bogus
    data held; the allowance's ends, a refused query counted shed; a validator question unanswered indeterminate;
    the validation's cost), the config tests in `apps/dedensd/src/config/recurse.rs` and `sources.rs` (the kept
    root anchors of a validating recurse stage), `crates/dedens-sim/tests/recursion.rs` (each capture of the first
    run resolved validated from the root by `dedensd`'s loop, AD as signed, within `queries` and `validation`).
  - Rejected: the validator beside the resolution in the server, each question a resolution of its own (two state
    machines, limits per question: a client question could cost 64 resolutions); Unbound's quota per validator
    fetch (64 questions of 32 queries); judging cached verdicts again (the signature memo, D86, makes it cheap, but
    the verdict is held already); stale data for a bogus answer (the data is what failed).
- D198 (amended by D199; builds on D191, D195) The recursive resolver minimises its questions (recursive step 11, RFC 9156),
  relaxed by default: privacy without the failures strict mode meets on servers that deny empty non-terminals.
  - Shape: `dedens_resolver::Minimisation { Off, Relaxed, Strict }`, the fifth argument of `Resolution::start`;
    `Recurse::with_minimisation` (default `Relaxed`); `dedensd`'s `recurse` stage `qname_minimisation: relaxed |
    strict | none` (the step's `off` is YAML's boolean false). Each name a task resolves (the client's, a server
    name looked up, a CNAME's target) is minimised on its own, from the root: the servers of a zone are asked the
    name one label below it, type A (§2.1, §3 step 3), the full question once that is the name. The QTYPE is the
    client's at the full name (a DS question asks its parent, one label short, so in full; §3 step 3).
  - Responses (§3 step 6) to a minimised question: a referral is followed (D191); an answer, a CNAME or NODATA show
    the name exists, and the next label is asked (6c), as does a CNAME chain to NXDOMAIN, whose chain would answer
    the client's name wrongly (Unbound reads the RCODE alone and takes it as a failure). Relaxed, NXDOMAIN (§1: servers deny empty non-terminals), REFUSED, SERVFAIL, FORMERR or an
    unusable response has the full name asked, as Unbound's `qname-minimisation-strict: no`; strict, NXDOMAIN ends the resolution (RFC 8020 §2) and any other
    failure goes to the next server, minimised. A server that responded usably may be asked the next question,
    and the one whose response turned minimisation off the full name, but for one that failed (REFUSED, SERVFAIL,
    unusable): it is asked the full name after the servers not asked yet, as a timed-out one is (D194), not at
    once. Unbound's relaxed mode too goes on to its next target.
  - Bounds (§2.3 MUST), Unbound's (`iterator/iterator.h`, `processQueryTargets`): `MINIMISE_COUNT` 10 questions per
    name, the 10th the full name; `ONE_LABEL` 4, the first questions one label longer each, the rest of a name of 10
    labels or more spread over the 6 left: 34 labels of `ip6.arpa` take 10 queries, not 34 (labels 1, 2, 3, 4, 9,
    14, 19, 24, 29, 34). Relaxed, `MINIMISE_TIMEOUTS` 3 timeouts in a row on one minimised question have the full
    name asked (`MAX_MINIMISE_TIMEOUT_COUNT`). The count restarts at a CNAME's target and at a delegation from the
    cache below the last question, as Unbound's `INIT` state. Every minimised query leaves through
    `Resolution::send`, so `Limits::queries` (32) and the time bound hold: a name adds at most 9 minimised
    questions, within the same bounds. The shared queries of D195 are keyed by the question sent, the
    minimised one: a resolution waiting on another's minimised query reads the reply against its own question.
  - Deviations from Unbound and from the step: relaxed NXDOMAIN asks the full name where Unbound ends on a name it
    expects signed (no validation yet, step 10); a minimised name answered from the cache is asked again where
    Unbound skips cached NOERROR, negative caching (D199) skips it for a NODATA cached by name and type, and RFC 8020's NXDOMAIN cut for a secure NXDOMAIN;
    no shortcut for underscore labels (§2.3 MAY); the full name's QTYPE is the client's where Unbound asks A first
    for other types; the step asked NXDOMAIN on a minimised name to end the resolution in every mode, which only
    strict does, the relaxed mode's point being the servers that deny empty non-terminals.
  - Test data: `testdata/recursion/minimised/` (`just capture-minimisation`, `examples/capture_minimisation.rs`)
    holds resolutions the resolver itself made, strict, one server pinned per zone and its draws seeded, so the
    replay sends the same questions: `ent` (`_xmpp-server._tcp.jabber.org SRV`, through the empty non-terminal
    `_tcp.jabber.org`) and `ip6` (a 34-label PTR). D188's captures are of a full-name iterator, so their tests
    resolve with `Minimisation::Off`.
  - Tests: `crates/dedens-resolver/tests/minimisation.rs`: each zone asked one label below it, type A; the 10
    questions of a long name and of §2.3's 18-label example; the queries bound reached by minimised questions; the
    empty non-terminal's response changed to NXDOMAIN (relaxed: the full name; strict: NXDOMAIN) and to REFUSED; 3
    timeouts; a minimised query shared with a resolution of the name it asks. The config tests in `apps/dedensd/src/config/recurse.rs`.
  - Rejected: strict by default (RFC 9156 §1 reports relaxed causes almost no failures, strict some); a bound per
    zone (the per-name count with `Limits::queries` bounds the whole); `Limits` fields for the counts (RFC 9156
    and Unbound fix them; nobody tunes them).
- D199 (amends D190, D193, D194, D195, D198; builds on D22, D74, D77, D124, D191, D197) The recursive resolver caches negative
  answers and resolution failures (recursive step 12): RFC 2308 §5, RFC 8020 §2, RFC 8198 §4-§5, RFC 9520 §3.2.
  - Entries. `Entry` of D193 gains two variants in the same `Store`, so the byte budget (D116) and the eviction
    stay one. `Absent`: the SOA and the denial records (NSEC, NSEC3) of one negative answer, their ranks, the
    verdict and the expiry, under a key of `0x80` (no wire name starts above 63), the name lowered, and the type
    asked for a NODATA, ANY for an NXDOMAIN. `Held`: a failure, under `0x81`, the name, the type and a server set.
    Neither key has a class, unlike an `RRset`'s: only IN is resolved, so a second class would need it in both.
    `KEY_LEN` is 1 + 255 + 2 + 8. A positive lookup ignores both; an entry over `entry_limit` is not cached; the
    cost is the `Rrset`s' (`tests/memory.rs`). A new entry replaces a held one that expired, that has a lesser verdict (secure over
    insecure over unchecked) or the same verdict and other data; one with a lesser verdict is dropped.
  - What is stored, when. The client's question only, when its resolution settles: a NODATA or an NXDOMAIN judged
    secure or insecure (D197), or, with no validator, unchecked. Never bogus, failed, without SOA (D192), YXDOMAIN
    or the answer to a lookup of the resolution's own (an address, a cut). The validator's own questions' negative
    answers (a DS's NODATA) are not stored: their verdict is the validator's end, and it reads no entry (to
    decide, TODECIDE). With a validator an unchecked entry is ignored. The name is the end of the CNAME chain
    (the chain itself is the cache's), so a chain's NXDOMAIN is cached under the last target.
  - TTL (RFC 2308 §5): the least of the SOA's TTL, its MINIMUM field and the sets' TTLs, as `Config::negative_lifetime`
    bounds it: `min_ttl` raised to for unchecked or insecure, none for secure, `max_negative_ttl` (3 hours,
    D124) at most, and `bogus_ttl` and `max_insecure_ttl` as for any set. An entry's sets are all served with the
    time it has left. Unbound: `max_negative_ttl` 1 hour by default, the same least of two (`dns_cache_store`).
  - Lookup (`Resolution::begin`, after the positive entry and a CNAME, before `closest`): the NODATA under (name,
    type), the NXDOMAIN under (name, ANY), RFC 8020 §2: the NXDOMAIN of an ancestor (not the root's), then RFC 8198:
    the spans. Every hit is logged at `debug!` and counted: `dedens_resolver_denials_total{source=exact |
    below_nxdomain | aggressive}`. The answer is the entry's SOA and denial records, with the chain the resolution
    held.
  - RFC 8020 §2: only a secure NXDOMAIN denies the names below it. Unbound's `harden-below-nxdomain` (default yes,
    `services/cache/dns.c`) does too, from the secure message only, not above the stub's or a forward zone's
    cut, and marks the synthesised answer unchecked so the validator runs again; here the entry's proof stays
    attached and is served as it was, not validated again, within its TTL. An insecure NXDOMAIN (an unsigned
    zone, or a signed one under an opt-out span) denies the one name: no proof says its server answers as RFC 8020
    asks, and a wrong cached NXDOMAIN would deny a whole subtree.
  - RFC 8198: `Spans`, an index kept by `RrsetCache::insert` for each secure NSEC or NSEC3 `RRset` whose signer is
    above its owner (the apex): per apex, the NSEC owners in canonical order (RFC 4034 §6.1) or the NSEC3 hashes
    (only a set whose signatures all have one signer, an extra one being a server's;
    one salt and iteration count, SHA-1 only, at most 150, as D74's `MaxIterations`; a zone whose parameters
    change starts again; an NSEC3 only when its owner is one label below the apex, RFC 5155 §3, so one at the
    apex of its signer, a child's, is not indexed under the hash its first label spells). It holds names only:
    `aggressive::synthesise` fetches the neighbours' `RRset`s, each fresh and secure, and the zone's SOA (secure),
    and hands them to `dedens_dnssec::denial::prove`, the validator's own proof (D74), for the name and type. A set counts only if every signature on it has the apex for signer (RFC
    6840 §4.1, as the index requires on insert): a `RRset` is keyed by owner, type and class, so a child zone's NSEC
    at its apex, or an NSEC3 of a child named like one of the parent's hashes, may have replaced the parent's
    record the index still names, and the child's span proves nothing for the parent's names. An NSEC or NSEC3 at the
    apex of its signer (a signature of it has the owner for signer, whoever else signed it) is kept under its own
    key (`0x82`), apart from the one of the same name that another zone signs (the parent's NSEC for a delegation,
    the parent's NSEC3 at the hash of a child's name), so neither evicts the other and a lookup of one of the two
    types prefers the apex's. Unbound's `PACKED_RRSET_NSEC_AT_APEX` (`validator/val_neg.c`) is set for an NSEC
    alone, from the data's SOA bit (`util/data/msgparse.c`), and it fetches an NSEC3 with no flag; dedens goes
    further for NSEC3, because anyone may register a name equal to a hash of the parent and sign an NSEC3 at it,
    the attack below, which the key closes for both types. Without it anyone could register `<hash of nl.>.nl`,
    sign an NSEC3 at its apex and ask for it: the answer is secure, replaces the TLD's record at the hash of its
    apex, which every closest encloser proof under it needs, and the proofs fail until the record is stored again
    (78 queries for a name under nl., measured, repeatable at will). The proof: the closest encloser and the wildcard are
    proved, §5.3 and §5.4. NXDOMAIN (not the compact form, which has no NXDOMAIN), NODATA and wildcard NODATA are
    synthesised. Not synthesised: a proof with the opt-out flag (an unsigned
    delegation may be there, RFC 5155 §6: an opt-out answer is insecure, so a captured one never enters the index, but
    a record inserted secure does, and the proof is refused: tested); a DS, ANY, RRSIG or NXNAME question; a name
    whose proof needs an NSEC3 hash beyond `NSEC3_BLOCKS` (2048 SHA-1 blocks a lookup, D77's idea); a wildcard
    that matches (§5.1: the cache does not synthesise the positive answer). The index's bytes (an estimate per name,
    `Owner` plus its wire length plus a node) are 1/32 of the cache's capacity (`SPANS_SHARE`), taken out of the
    store's, in shards by apex; over it, the zone of the shard used least recently goes whole (a lookup that finds
    the zone is a use, as Unbound's negative cache is an LRU, so a busy zone stays; the least recent is found by
    a scan of the shard's zones, once per eviction under its lock, which costs nothing at 1/32 of the capacity but
    is quadratic if one insert evicts many tiny zones). An owner or hash whose record the cache does not hold fresh,
    secure and signed by the apex any more (expired, evicted, replaced) is dropped when a lookup misses it: it would
    shadow its range until its zone went. The drop races a store of the record: the insert may find the owner still
    indexed (nothing to add), then the drop removes it, and the fresh record is not indexed until it is stored again,
    a miss and no more. A synthesised answer's TTL is the least of
    the sets', the SOA's MINIMUM included (§5.4).
  - Switch: `aggressive_nsec: true` by default in the `recurse` stage (`Recurse::aggressive_nsec`,
    `Resolution::aggressive_nsec`): it is the owner's choice (plan README, choice 5), RFC 8198 being a SHOULD,
    Unbound's `aggressive-nsec` being on by default as well. Off, only the exact entries and RFC 8020 act.
  - Unbound (`validator/val_neg.c`) differs: its negative cache (`neg_cache_size`, 1 MiB by default) is a separate
    store of names and the NSEC `RRset`s stay in the rrset cache, as here, but it reads NSEC3 for DS questions only
    ("no aggressive use of NSEC3 for now"), accepts an NSEC set that is unchecked with a signature, and
    synthesises the positive answer from a cached wildcard set. Here NSEC3 serves every type, only a secure set
    counts, a DS never uses a span (the opt-out insecure delegation of `neg_nsec3_proof_ds` needs the trust
    anchor's name, `topname`, which a cache has not), and a wildcard answer is not synthesised.
  - RFC 9520 §3.2: a resolution that ends `Unreachable`, `Network` or `Unusable` (every server of the delegation
    asked, nothing usable: `Heard::failure`) holds the failure under (name, type, server set): the zone and the first
    `Limits::servers` of its NS names (an `Rrset` sorts its RDATA: the same first names whatever the order they
    came in), hashed in any order with a keyed hash, the delegation the resolution would ask:
    the closest one with an address, and each cached one closer with none, which `closest` goes by and a lookup of
    the question would ask the parent about again (the zones of TsuNAME and NXNSAttack have no address). The next resolution of the same question to the same set ends at once with that failure,
    logged and counted (`dedens_resolver_failure_holds_total{outcome=recorded | served}`), until the hold expires.
    The hold is `failure_min` (5 s by default, 1 s at least, §3.2) and doubles for each failure after one expired,
    to `failure_max` (5 minutes at most, §3.2); a failure during a hold is not counted; a quiet spell longer than
    `failure_max` starts again (D43's schedule, one rule in two caches). `Limit`, `Bogus` and `Indeterminate` are
    not held, nor is a failure after a limit was reached (an address lookup's) or a bogus retry shunned the
    servers: a limit is the question's own, and a bogus answer is asked again of other servers (D197). Nor is a
    failure after an exchange failed on our side (`Reply::LocalError`: a send error, no sign of the servers failing;
    `Resolution::failed_here`, set in an address lookup too: the servers of a zone whose addresses were not found
    were never heard failing). A host without IPv6 (`ipv6.disable=1`: EAFNOSUPPORT or EADDRNOTAVAIL binding `[::]`) is not
    a local failure: the transport tells it `ServerError::Unreachable { sends: 0 }` (D190; over TCP, EAFNOSUPPORT only, `ServerError::Tcp`), the infra cache backs the
    server off (D194), IPv4 servers are preferred from then on and `failed_here` stays unset, so the holds work. Unbound
    has `do-ip6: no` for it; here no switch, the host tells. An ICMP unreachable (`Reply::Unreachable`) may hold, as §3.2 allows: a spoofed one
    can make a resolver hold a set for up to `failure_max`, a cost the RFC accepts. A hold
    that would outlast `failure_max` (a clock gone back) is no hold, as in the response cache. The
    server set is part of the key so that a delegation that changed, or another name's servers, is asked. Unbound
    holds nothing per question: its infra cache backs each server off (D194) and `serve-expired` is another matter.
  - Rejected: a separate negative cache (a second budget; Unbound's); RFC 8020 from an insecure NXDOMAIN (Unbound
    does not either); validating the synthesised answer again (the proof is already secure and attached, a second
    validation spends the budget of D117 for the same verdict); synthesising from unchecked NSEC records
    (Unbound does: a record whose signature nobody checked proves nothing); the hold per server (D194's) or per
    name alone (a failing server set would be asked for each other type).
  - Tests: `crates/dedens-resolver/tests/negative.rs` (the captured NXDOMAIN of sidn.nl with NSEC, of nl with NSEC3,
    an opt-out zone's insecure answer, NODATA of signed and unsigned zones): an entry per name and type, the TTL
    bounds, a name below a secure NXDOMAIN not asked and below an insecure one asked, a second name in a span
    answered without a query (NSEC and NSEC3, any type, with the switch off asked, a name not covered asked), a
    failing set held, backing off to `failure_max`, not held for another type, a limit and a local send error not
    held; each guard of the index and the synthesis (secure only, the apex the one signer, opt-out, DS, the SOA's
    MINIMUM, a validating resolution reading no unchecked entry) with a test that fails without it, the real records
    moved to another zone's names where no capture has them (a child's NSEC, a changed chain or hash, an expired
    owner, a zone used while others come);
    `tests/memory.rs` with the spans and negative entries; `apps/dedensd/src/config/recurse.rs` the setting.
- D200 (amends D72, D73, D127, D128, D195) The recursive resolver follows the root's trust anchors through a key
  rollover by RFC 5011 (recursive step 13), from the root's DNSKEY `RRset` it asks itself; the signed download
  (D127, D128) seeds it. A server that missed a rollover's download (IANA unreachable, a file refused) follows
  the zone, the source the keys sign.
  - Shape: `dedens_dnssec::Rollover` (sans-IO, `anchor/rollover.rs`, beside `TrustAnchors` and the `rrsig`
    verification it needs; `dedens-roots` holds data, no crypto). Per key `KeyState { AddPend { until }, Valid,
    Missing { since }, Revoked { seen } }`; RFC 5011 §4's Start and Removed are a key not held, as Unbound drops
    them (`autr_cleanup_keys`). `Rollover::seed(anchors, records, now)` verifies the `RRset` with the anchors in
    use, DS or DNSKEY: the keys they name are Valid (Unbound's `key_matches_a_ds`; a DNSKEY anchor in its revoked
    form is a tombstone, not a key), other SEP keys AddPend.
    `observe(records, now)` applies revocations first, a REVOKE key signing the `RRset` itself (§2.1;
    `rrsig::verify_revocation`, the one check a revoked key passes, D73), of a Valid or Missing key only (an AddPend key
    whose plain form is gone is dropped, §4's KeyRem; Unbound's `do_revoked` revokes only VALID or MISSING keys), even
    when no trusted key signs the rest; then needs a Valid or Missing key's signature, else changes nothing more and
    errs. The table (§4): a new SEP key AddPend until now plus the larger of 30 days and the RRSIGs' original TTL, the
    lowest one so that a bogus signature beside them stretches nothing (§2.4.1), Valid when seen past it, dropped when
    unseen before; Valid unseen Missing, Missing seen Valid; Revoked kept for good, a tombstone (§2.4.2 lets a resolver
    forget it after 30 days, but a stale seed would trust it again: §2.1 and §4 make a revocation final). This
    deviates from Unbound, which moves a revoked key to REMOVED after the del-holddown and then neither writes nor keeps
    it (`autr_cleanup_keys`): it never reseeds while a state exists, and `reseed` here does, so a tombstone forgotten
    would be trusted again by a stale download. `reseed(anchors, records, now)` replaces the state by `seed`, the
    tombstones kept: a key held Revoked is trusted through no DNSKEY anchor, no DS, no answer.
    `without_revoked(anchors)` takes a tombstone's key out of other anchors. `anchors()` are the DNSKEYs of Valid
    and Missing keys, none when none.
  - Bounds (`Rollover` constants, compared with Unbound's `validator/autotrust.c` and BIND's `lib/dns/zone.c`):
    hold-downs 30 days (Unbound's defaults, BIND's `dns_zone_mkey_month`); `KEEP_MISSING` 366 days, a Missing key
    dropped past it while another is Valid (Unbound's `keep-missing`; BIND and RFC 5011 keep it forever); the
    wait between queries the verified TTL's half (the least of the `RRset`'s, original TTL and seconds to the
    signatures' end, D73) within an hour and 15 days (§2.3's floor, as Unbound's `set_tp_times` and BIND's
    `refresh_time`: the root's TTL of 2 days makes it a cached answer's or a signature's end drawing near that
    reaches it); an hour after a failure (§2.3's `retryTime` floor); the default verification budget per answer;
    the state text 64 KiB, which is read and written no longer (a longer one is not saved, warn!); 32 keys
    followed that are not revoked, missing ones included (RFC 5011 §2.4.3 expects a handful), a new key past it
    not followed, warn! once when it is reached; a new key is also not followed when the text would pass 64 KiB
    with every key held written revoked, its longest line, so that a state saved is always read again; 32
    tombstones besides, the oldest revocation forgotten past them, so that a key signing what it should not
    cannot fill the state. A key a DS anchor digests, which signs the `RRset` a state is seeded from, is followed
    past the bounds (the operator's anchors are few): a state that held none of the keys it verified with would
    be seeded with an `RRset` it cannot verify.
  - `dedensd`: a validating `recurse` stage without `trust_anchors` follows the root's keys. The state is
    `root-5011` in `state_dir`: `dedens rfc5011 1`, a line per key (state, time, DNSKEY), `end` last so that a
    file cut short does not read; written whole (D104) when it changed, kept by the leftover sweep, read at the
    first load. Its anchors win over D128's, downloaded or bundled, with a warn! when they disagree (once at each
    change of either, debug! at the reloads between): the state was proven from the zone, key by key, since a seed
    the download gave. No state (no file: only NotFound), or one whose content does not read (warn!; a corrupt
    text, not UTF-8, too long, no regular file or a symbolic link): D128's anchors serve and seed a new state from
    the next answer; the file is first renamed `root-5011.bad.<unix seconds>` (`.<n>` more in the same second, 16
    names at most, flushed to disk: an earlier one is the evidence of what went wrong first, never overwritten,
    never swept), for the operator, since the new state would overwrite its tombstones. A file that cannot be
    renamed (no free name, a directory not writable) is kept as it is, as the next case. A file the system fails
    to read (EACCES, EIO, no memory: it may be a good state), or of a version of `dedens rfc5011` this build does
    not know (a newer build's, run before a rollback: its tombstones are not this build's to discard; told by its header
    alone, a number above 1 of digits and no leading zero, whatever length or end follows), stays where it is, with a
    warn!: D128's anchors serve, a probe fails with `RETRY`, nothing is seeded or written, and the next use reads the
    file again. Until it does, the validators hold D128's anchors as they are, so a key the state holds revoked is
    trusted while it stays unreadable: the trade-off of serving anyway, where refusing to serve would fail every answer
    on the mode of a file. The first answer after the state reads again reloads them, filtered by it, also when a reload
    that read it failed later (a bad configuration keeps the old pipeline): the seed served stays noted until an answer
    takes it. A state whose keys are all revoked is kept, serving D128's anchors less the tombstones (warn!), also when
    D128's anchors predate the revocation: a validator never trusts nothing, where RFC 5011 §5 and Unbound
    (`autr_tp_remove`) make the zone insecure. A state no key of which signs an answer D128's anchors sign, offline past
    a whole rollover (RFC 5011 §6 leaves it to the operator), is replaced by those, the tombstones kept, with a warn!.
    Forward stages keep D128's anchors.
  - Operator: the state is the server's to write and the operator's to read, and to reset (a key lost to a mistake,
    a tombstone to forget): stop `dedensd`, delete `root-5011` (and the `root-5011.bad.*` once read) in `state_dir`,
    start it: D128's anchors seed a new state at the first answer, as a first start does, and the tombstones
    are forgotten: a key the download still lists is trusted again unless the zone publishes it revoked.
  - Queries: `Probe` in `reload::Current` holds the next query's time; the first serving thread past it takes it
    and resolves `. DNSKEY` through `Pipeline::root_keys` beside the query it serves, as priming (D195): no client,
    no validation (`Rollover` verifies), and the `RRset` cache may answer, its TTL bounding the age. The answer, its
    RRSIGs with it (empty when it failed), goes to the thread reloading, which observes it, saves the state, sets
    the next time and reloads (D55's last configuration) when the anchors trusted changed; a reload that fails
    (a file the configuration names that does not load now, or the downloaded lists) is tried again on the next
    tick (D104), the state being saved already; so is a SIGHUP's that fails after an answer queued with it changed
    the anchors (it is followed all the same), where a SIGHUP's that changed none waits for the next one. A server
    with no queries asks nothing; a start asks at the first query. A task that took the query and was dropped or
    panicked hands an empty answer (a guard, `Probe::take`), a failure asked again in an hour, not left unasked.
    `dedensd_root_key_probes_total{outcome}`: `followed`,
    `failed`.
  - Test data: `testdata/dnssec/rollover-*.zone` (`just capture-rollover`), the root's DNSKEY `RRset` and its
    RRSIGs from the Internet Archive's copies of `https://www.internic.net/domain/root.zone`, through the
    KSK-2010 to KSK-2017 rollover (2017 to 2019): KSK-2017 added, signing, KSK-2010 revoked (tag 19164) then gone.
    The KSK-2017 to KSK-2024 rollover has not revoked yet.
  - Tests: `crates/dedens-dnssec/tests/rfc5011.rs` (hold-downs, revocation, missing, an answer no trusted key
    signs, the state text, its prefixes and an unknown version), `apps/dedensd/src/rollover.rs` (seeding, a restart, a
    state that does not read, is a link, is of an unknown version, cannot be set aside or cannot be read, a revoked key
    never trusted again, also after the state read again, the query's time), the config test in
    `apps/dedensd/src/config/sources.rs`, the `. DNSKEY` resolution in `crates/dedens-server/tests/recurse.rs`; fuzz
    target `parse_5011_state`.
  - Rejected: the download winning (a file on a site; the zone is what RFC 5011 trusts, and a download missing
    the roll would keep a revoked key); following without the download (a start with no state would trust the
    bundled anchors alone, older than the download); a timer thread in `dedensd` (the serving threads own the
    I/O and the stage); Unbound's DS entries kept in the state (the seed's DS name keys that turn Valid at once);
    following forward stages' anchors (the upstream's answers, out of the step); non-root anchors (out of the step).
- D204 (amends D74; amended by D206, D207, D209, D210, D214, D232, D235) Zones (`dedens-zone`, the authoritative phase's data): a `Zone` is what `Zone::load(origin, source, include,
  &Limits)` returns for zone text, checked, and it never changes: a change loads a new `Zone` and the server swaps
  it in whole (`Arc`, as D24's pipeline), so a query sees one version from start to end and a reload that fails
  leaves the served one. Loading does no I/O: `$INCLUDE` is a callback giving the bytes of a file (D25: the
  reader hands it back to the caller); the journal's file is D207's. Layout: a sorted `Vec` of names in canonical order (a `BTreeMap` first, D206) (`Name` orders so, RFC 4034 §6.1,
  moved from `denial`, which amends D74 where the order was private), each `Node` with its `RRset`s by type, RDATA
  already wire bytes, the RRSIGs apart by the type they cover, a `Kind` (authoritative, delegation point, occluded,
  empty non-terminal), the wildcard and DNAME owner marks, and the places of the nodes whose addresses its NS, MX
  and SRV records' hosts give (D206); beside the nodes, each one's lookup key, which the searches compare (D206).
  Every ancestor of a name down to the apex is a node (RFC 4592 §2.2.2). An `RRset` has one TTL and its duplicates
  merged. A sequence and not a trie: answering needs a lookup and a predecessor in canonical order (NSEC), which a
  sorted sequence gives; D206 replaced the first layout, a `BTreeMap`, by a `Vec`, measured.
  - Errors, each with file, line and column (`ZoneReader::at`), all reported up to `Limits::errors`, the load
    refused: another class than the first record's (RFC 1035 §5.2), a record outside the zone (§5.2), RDATA its
    type refuses, no SOA at the apex, a second SOA or one below the apex, no NS at the apex (§5.2), a CNAME beside
    other data but RRSIG and NSEC (RFC 2181 §10.1), a second CNAME (§10.1) or DNAME (RFC 6672 §2.4) at a name, a
    CNAME and a DNAME at one (§2.4), a DNAME beside an NS below the apex (§2.3), text the reader refuses, an
    `$INCLUDE` the callback refuses.
  - Warnings, the load accepted: the TTLs of an `RRset` differ (RFC 2181 §5.2); a delegation's name server inside
    the delegation with no A or AAAA record at it (RFC 9471 §2: the glue is missing); names below a DNAME (RFC 6672
    §2.4: kept, occluded, never answered from), once per DNAME. Data below a delegation point is kept, occluded
    (RFC 1034 §4.2.1).
  - TTLs of an `RRset`: the lowest, with a warning. NSD warns and keeps the first (`zonec.c` `zonec_accept`, "TTL
    does not match the TTL of the RRset"), BIND warns and takes the prior one (`lib/dns/master.c`, "TTL set to
    prior TTL"), Knot warns and takes the last (`src/knot/zone/zonefile.c`, `node.c`); all three exempt RRSIG. The
    first and the last depend on the file's order; RFC 2181 §5.2 says to treat the set as the lowest.
  - Against the prior art: a DNAME's children are an error in Knot (`check_dname`), a warning here with the data
    kept occluded; Knot's glue check (`check_delegation`) is an error, here a warning, the glue being the parent's
    to give.
  - `Limits`, each a field with a reason and a test (`crates/dedens-zone/tests/limits.rs`): records 2^24, names 2^24
    (empty non-terminals count), records per `RRset` 100 and `RRset`s per name 100 (BIND's `max-records-per-type` and
    `max-types-per-name`; its `max-records` is unlimited), RDATA bytes 2^30, `$INCLUDE` depth 8 (Knot and BIND have
    no bound: a file that includes itself must end), errors reported 100, NSEC3 iterations 150 (D209).
  - The comparison (`Name::cmp`, step 01 of the authoritative speed-up): two names stored uncompressed read their
    labels root first through the offsets of their length bytes, a `[u8; 127]` array each, bytes compared before
    any lowercasing; a name with pointers is walked in place, both names' labels counted then paired leaf first at
    the same depth, the last pair that differs ordering them. It replaced arrays of label slices filled then
    reversed, 8 for short names, which cost the bisections most of their time (`docs/benchmarks.md`). The old order
    is the oracle of a property test (`crates/dedens-proto/tests/dnssec.rs`). The load sorts with it; a loaded
    zone's searches compare keys instead (D206, step 02).
  - Test data: the RFC example zones of `testdata/zones/` (RFC 1035 §5.3 with its `$INCLUDE`, RFC 4035 and RFC 5155
    appendix A), each refused in a broken variant by the check naming it. `every_type.zone`, the fuzzing seed, is not
    a zone for the loader: it holds records of the classes CH, HS and CLASS32 and a name outside the zone, so the
    tests show its refusals and load it with them made right. The root zone's capture is not loaded here (D207's
    tests load it). Fuzz target `load_zone`; bench `load_dedens` (`crates/dedens-bench/benches/zone.rs`).
  - Rejected: a `Zone` edited in place (a query would see half a change; a lock on the read path); the first or
    last TTL (the file's order would decide); an error for differing TTLs (BIND, NSD and Knot accept them); refusing
    data below a delegation (RFC 1035 §6.1 zones hold glue; a transfer carries occluded data); the checks as a pass
    over a finished `Zone` (the errors would lose their lines).
  - Attack bounds: each bound of the server, D204 to D211, D214 to D217 and D225, the hostile input that reaches it, the
    answer and the metric, and where; none of D212 (the CLI's 2^21 records of a transfer, no test reaches it: a
    scripted primary would send two million) or D213 (a benchmark) is a server bound. `sim` is
    `crates/dedens-sim/tests/`, `fuzz` a target of `fuzz/`; every scenario passes on each seed.

    | Bound | Value | Attack: answer (metric) | Test |
    |---|---|---|---|
    | Zone `Limits` (D204, D209): records, names, per `RRset`, `RRset`s per name, RDATA bytes, `$INCLUDE` depth, errors, NSEC3 iterations | 2^24, 2^24, 100, 100, 2^30, 8, 100, 150 | a zone one past each: refused, the limit named (`ErrorKind::Limit`); errors past 100: the load stops | `crates/dedens-zone/tests/limits.rs`; fuzz `load_zone` under small limits |
    | TSIG fudge (D205) | 300 s | a primary's clock 600 s ahead: BADTIME, no transfer (`refreshes_total{result=failed}`); within either side: verified | sim `secondary.rs` `rfc8945_s5_2_3_a_clock_past_the_fudge_is_badtime_and_no_transfer`; `crates/dedens-tsig/tests/server.rs` `s5_2_3_the_fudge_is_either_side` |
    | Replayed signed request (D216, RFC 8945 §10) | the fudge's window; 1024 remembered per key | a signed UPDATE sent again: dropped while the first waits for its reply, then answered the first's RCODE and never made again; past 1024 the oldest forgotten | `crates/dedens-server/tests/update.rs` `rfc8945_s5_2_3_a_signed_update_seen_is_not_admitted_again`, `d216_the_requests_remembered_are_bounded_per_key` |
    | Unsigned messages of a stream, MAC floor, time signed (D205) | 99; 10 bytes; 2^48 - 1 | 100 unsigned: refused; a shorter MAC: FORMERR or BADTRUNC; a time signed past 2^48 - 1: not built | `crates/dedens-tsig/tests/{stream,server}.rs`, `crates/dedens-proto/tests/tsig.rs` `s4_2_limits`; fuzz `tsig_verify`, `transfer_signed` |
    | Alias chain, name length (D206) | 11 links; 255 bytes | an in-zone CNAME or DNAME loop: shown once, the chain cut at 11; a DNAME past 255 bytes: YXDOMAIN | `crates/dedens-zone/tests/answer.rs` `s4_3_2_a_chain_is_followed_up_to_max_chain_links`, `s4_3_2_a_loop_of_aliases_is_shown_once`, `s2_2_a_dname_that_leads_to_itself_is_a_loop_shown_once`, `s2_2_a_name_made_too_long_is_yxdomain_with_the_dname`; fuzz `zone_answer` asserts the bound |
    | Journal (D207) | 100 MiB, 20 changesets; file 2^30 | changesets past a bound: the oldest dropped; a longer file: left unread | `crates/dedens-zone/tests/journal.rs`; fuzz `journal_read` |
    | Zones, zone file (D208) | 10 000; 2^30 bytes | one more: the configuration refused; a longer file: not loaded | `apps/dedensd/src/config/authoritative.rs` `at_most_max_zones`, `apps/dedensd/src/zones.rs` `a_file_over_the_most_bytes_is_refused` |
    | Transfer in (D210): time, idle, messages, records, bytes, SOA query | 120 min, 120 s, 2^24, 2^24, 1 GiB, 10 s | each past a smaller bound: `Limit::*`; a primary stalled mid-message: cut at 120 s, transferred at the next try (`refreshes_total{result=failed}` at least 1, `full` 1); a primary silent: failed at 10 s, the next SOA query 10 s after the first when a NOTIFY waits | `crates/dedens-net/tests/transfer.rs` `limits_each_bound_refuses` (every bound, the time with a short limit; the 120 minutes of a transfer out are D214's, D232); sim `secondary.rs` `rfc5936_s2_3_a_transfer_stalled_mid_message_is_cut_at_the_idle_bound`, `rfc1996_s4_4_a_notify_flood_during_a_refresh_brings_one_more_refresh`; fuzz `transfer_stream` |
    | Hostile primary (D210, D215) | | serial going back: not followed; IXFR removing an absent record: refused, the zone kept | `crates/dedens-net/tests/transfer.rs` `rfc1982_serial_going_back_is_refused`, `apps/dedensd/tests/secondary.rs` `rfc1982_3_2_a_primary_behind_is_not_followed`, `crates/dedens-zone/tests/differences.rs` `s4_a_record_to_remove_that_the_zone_lacks_is_refused_with_its_place` |
    | Keys, secret file, list networks (D211) | 1000; 1024 bytes; 1000 | one more: the configuration refused | `apps/dedensd/src/config/authoritative.rs` `at_most_max_list_networks_and_max_keys`, `access_list_and_key_mistakes_are_errors` (the secret file) |
    | Transfers out (D214): at once, per client, write wait, queue | 10, 2 (a /64 for IPv6), 10 s, 128 KiB | five clients start two AXFRs each and read nothing: a third of one (the others not yet started) and an eleventh SERVFAIL, UDP answered meanwhile, the stalled cut 10 s after their first stalled write, then a whole AXFR (`transfers_total` `limited` 2 and the late client's refused asks, `cut` 10, `done` 1) | sim `transfer.rs` `rfc9103_6_3_3_a_flood_of_stalled_transfers_is_bounded_and_cut`; `apps/dedensd/src/serve/transfer.rs` `s6_3_3_transfers_are_bounded_per_client_and_in_all`, `a_client_is_an_ipv4_address_or_an_ipv6_64`; `apps/dedensd/src/serve/tcp.rs` `reading_waits_past_128_kib_queued`, `a_queue_that_never_empties_is_written_while_each_write_is_on_time`; `apps/dedensd/tests/transfer.rs` `rfc9103_6_3_3_a_client_that_does_not_read_holds_its_connection_and_its_transfers` |
    | Transfer out's time (D214, D232) | 120 min | a reader that leaves room for a message at each write, never holding a write past `TCP_WRITE`: cut at the deadline, not before it (`transfers_total{outcome=cut}` 1); the 120 minutes themselves are not run | `apps/dedensd/src/serve/tcp.rs` `a_transfer_past_its_time_is_cut_and_counted` |
    | Message size, history (D214) | 16383 bytes; 20 changesets | a zone of many records: messages under the size; an IXFR older than the history: AXFR | `crates/dedens-server/tests/transfer.rs` |
    | Secondary (D215): primaries, refreshes at once, timers, bootstrap | 16; 8; clamped; 5 s × tries² up to 7200 s | a hundred NOTIFYs during a refresh from a primary that never answers: two SOA queries in 35 s (`refreshes_total{result=failed}` 2) | sim `secondary.rs` `rfc1996_s4_4_a_notify_flood_during_a_refresh_brings_one_more_refresh`; `apps/dedensd/src/secondary/{mod,timers}.rs`, `apps/dedensd/src/config/authoritative.rs` (unit) |
    | UPDATE (D216): waiting, per zone, wait, the request's lines | 100, 8, 30 s, D204's limits | one more waiting: refused; no RCODE within the wait: SERVFAIL; an update past a limit of its line: refused | `apps/dedensd/src/updates.rs` `the_updates_waiting_are_bounded_by_zone_and_together`, `apps/dedensd/src/serve/upstream.rs` `an_update_is_waited_for_a_while`, `crates/dedens-server/tests/update.rs` `d216_an_update_beyond_the_limits_of_its_line_is_refused`; fuzz `update_message` |
    | NOTIFY (D217): waiting, targets, at once (so sockets: 8 × 16 = 128), retries | 10 000, 16, 8 (128), 5 × 3 s | past 10 000 waiting: dropped; a list of 17 targets: the configuration refused; a flood during a refresh: one more refresh, 10 s after the first SOA query (`notifies_total{outcome=accepted}` 100); a target never answering: the sends end after five | `apps/dedensd/src/secondary/mod.rs` `the_notify_requests_waiting_are_bounded`, `apps/dedensd/src/config/authoritative.rs` `notify_targets_are_read`, `apps/dedensd/src/notify.rs` `at_most_in_flight_zones_are_notified_at_once`; sim `notify.rs` `rfc1996_s3_6_a_notify_never_answered_ends_after_its_sends`, `secondary.rs` `rfc1996_s4_4_a_notify_flood_during_a_refresh_brings_one_more_refresh`; `crates/dedens-net/tests/notify.rs` `rfc1996_s3_6_the_sends_run_out`; fuzz `notify_answer` |
    | Rate limit before the HMAC, RRL in front of the zones (D113, D208, D211) | `rrl` rate and burst per network (D113) | a flood of signed requests with the server's key name and another secret from one network over UDP: the first answered BADSIG, the others slipped, TC set and unsigned, never checked; unsigned queries of a zone over the rate: TC, no answer | `crates/dedens-server/tests/tsig.rs` `d211_a_flood_of_signed_requests_is_limited_before_its_tsig_is_checked`; `crates/dedens-server/tests/access.rs` `rrl::an_authoritative_answer_is_limited_over_the_rate` |
    | Glue (D206): the response's size | the response's size | a referral of a hundred hosts: the addresses collected up to it | `crates/dedens-zone/tests/answer.rs` `s2_the_addresses_of_the_hosts_are_collected_only_up_to_the_size_of_the_response` |
    | Kubernetes mirror and versions (D225): Services, EndpointSlices, Namespaces mirrored; a Service's ready endpoints and a name's SRV; an address's PTR targets; a Service's records; records of a version | 100 000, 200 000, 100 000; 5000; 5000; 65 536; 2^20 | a cluster one past each: the newest left out (a Service past its records whole), counted (`Mirror::hits`, `Version::left_out`), the rest built | `crates/dedens-kubernetes/tests/build.rs` `d115_each_bound_of_the_mirror_leaves_the_newest_out_and_counts_it`, `d115_each_bound_of_a_version_leaves_the_newest_out_and_counts_it`, `d115_the_records_of_a_service_bound_leaves_it_out_whole`, `d225_an_address_keeps_as_many_pointers_as_the_endpoints_bound` |
    | NSEC3 denial (D209, D235): iterations, salt | 150; 255 octets (the RDATA's) | a zone at both: loaded, each NXDOMAIN with DO one name hashed, 755 SHA-1 blocks, 60 µs (0.6 µs at the default 0 and no salt); past 150: refused (`ErrorKind::Limit`) | `crates/dedens-bench/benches/zone.rs` `reply_signed` (`nsec3_150_salt255_nxdomain`); `crates/dedens-zone/tests/limits.rs` |
    | Random-subdomain flood (D113, D235) | `rrl` rate and burst per network (D113) | random names under a zone from one network: each an ordinary NXDOMAIN, the row above its cost, counted as any query, then TC past the rate | `crates/dedens-server/tests/access.rs` `rrl::an_authoritative_answer_is_limited_over_the_rate` |

    The corpus runs of step 18, 10 minutes each on the pinned nightly, two at once: `load_zone`, `zone_answer`,
    `journal_read`, `transfer_stream`, `update_message` found nothing; `tsig_verify` crashed in a minute: a request
    signed with bytes after its counted records, a TSIG then found that was not the one appended, fixed in
    `sign_request` (D205, `SignError::Misplaced`), then 10 minutes more found nothing. The step asked for an hour a
    target: 10 minutes is a deviation, decided for the time it takes (six targets, two at once, would take three
    hours), the corpora and the smoke test (`just fuzz-smoke`, every target on its corpus and variants of it)
    standing for the rest.

- D205 (amended by D211, D214, D216) TSIG (RFC 8945, `dedens-tsig`): sans-I/O, in a crate of its own: the keys and the signing belong to the
  authoritative server (steps 09 to 15) and to `dedens` (transfers, updates), not to the wire format, and the crate
  adds `ring`'s HMAC, `subtle` and `zeroize` to what depends on it only. `dedens-proto` has what is the wire format:
  `RecordType::TKEY` and `TSIG`, `TsigError` (BADSIG 16, BADKEY 17, BADTIME 18, BADTRUNC 22: the TSIG error field is
  16 bits, apart from the 12 bits of an `Rcode`), `Tsig` (the RDATA) and `find_tsig` (the last record of the
  additional section, which a second TSIG, one anywhere else or bytes after it make an error). TSIG is a meta type
  (RFC 6895 §3.1): it has no text form, the reader refuses it, and `Message::decode` leaves it an opaque record.
  - Algorithms (`Algorithm`): `hmac-sha256`, `hmac-sha384`, `hmac-sha512`, and `hmac-sha1` for interoperability
    (RFC 8945 §6: the one implementation that cannot do better); no `hmac-md5`, which the RFC makes optional. A key
    names one algorithm, a TSIG that names another gets BADKEY (§5.2.1). Names compare without case (§4.3.3: the
    key's, the algorithm's), and the MAC takes the key's name in lowercase. A `Key` zeroes its secret when dropped
    and its `Debug` never shows it; the HMAC key `ring` derives from the secret for each message is not zeroed
    (`ring` has no way: a limit, not a leak through the crate's API). The base64 of a secret is decoded by
    `dedens-proto`, which has no `zeroize`: the bytes of a decode that fails half way are not wiped (`Key::new`
    wraps a successful decode at once). Secrets are base64 as `kdig -y` and Knot write them, empty ones refused. The key files and the read before the privilege drop are D211's.
  - Server, `verify_request(&Keyring, wire, now)`, in RFC 8945 §5.2's order: a TSIG that does not parse, of a class
    other than ANY or with a TTL, or a MAC longer than the hash or shorter than the larger of 10 bytes and half of it
    (§5.2.2.1) is FORMERR, unsigned; an unknown key or algorithm is NOTAUTH with BADKEY, unsigned; a MAC that does
    not match is BADSIG, unsigned, compared in constant time (`subtle`); a time more than the fudge from the clock
    is BADTIME, signed, with the request's time and fudge and the server's time in Other Data (§5.2.3); only then
    the truncation policy. Each refusal says what to answer: `Refusal::Format`, or `NotAuth` which signs the answer
    in place (`sign`). A message with no TSIG gives `None`: whether to serve it is the server's policy (D211).
    The unsigned answer carries the request's Time Signed and the server's fudge, whatever the clock: RFC 8945
    §5.3.2 gives neither, and Knot's `knot_tsig_add` writes the request's time. Knot answers the unsigned errors as
    this does, in its captures (`axfr-tsig-bad-secret`, tested with a clock that is not the request's, so that the
    bytes match only by the request's time), and BADTIME signed (`axfr-tsig-bad-time`); for an unknown key it sends
    NOTAUTH with no TSIG at all (`axfr-tsig-unknown-key`, and for a key not allowed by the ACL), which RFC 8945
    §5.2.1 does not say (it asks for BADKEY, unsigned): the server here follows the RFC, and a client takes both.
  - Truncation: a MAC shorter than the algorithm's full length that passes the length rule and matches its prefix
    is refused BADTRUNC, signed with the full MAC over the truncated request MAC (§5.2.4, §5.4.4: the digest takes
    the MAC as it came), with the request's fudge and the server's time. No configuration: Knot refuses every
    truncated MAC too (`knot_tsig_server_check`'s "MAC truncation isn't supported", as FORMERR); a client of this
    crate never truncates and refuses a server's truncated MAC. Rejected: accepting truncation (the policy is the receiver's, §5.2.4; a truncated MAC weakens the
    key and nothing in the captured exchanges uses one).
  - Time: `FUDGE` is 300 s on what the crate signs (§10 recommends it; Knot's `KNOT_TSIG_FUDGE_DEFAULT`); the
    check takes the sender's fudge, either side of the clock, edges included, and never moves the clock (§5.4.3). A
    time signed has 48 bits at most (`MAX_TIME_SIGNED`). `now` is a parameter, so the tests pin it (`captures`
    replays Knot's exchanges at their own times). Rejected for now: a cache of the last Time Signed of each key,
    which §5.2.3 recommends (a SHOULD) against a replay inside the fudge window. Knot and NSD have none, a verifier
    that keeps state belongs to the server that owns the keys, and a replayed AXFR or IXFR request is read-only. The
    request that matters is an UPDATE (step 14: `docs/TODECIDE.md`). The fudge a sender writes is not capped either:
    it is the sender's to choose (§5.2.3) and a large one only widens the window.
  - Responses: `Request::signer` gives a `ResponseSigner`, which signs every message of a response: the first over
    the request's MAC, the message and the variables (§5.3), the next ones over the MAC before and the message and
    the timers alone (§5.3.1); every message, as §5.3.1 requires (a client accepts unsigned ones, below). The
    message must have room for the record: the signer refuses (`SignError::TooLong`) a message that the record
    would take past 65535 bytes and does not shorten it; fitting a UDP response (§5.3: the answer cut, TC set, the
    question and the TSIG kept) is the serving stage's job, D211's `Client::with_key`.
  - Client: `sign_request` gives the `ResponseVerifier` of its response, and `ResponseVerifier::new` the one of a
    request signed elsewhere. It refuses, `SignError::Misplaced`, a message with bytes after its counted records, a
    TSIG already, or records that do not decode (the last two before the HMAC is computed): the record it appended
    would not be the last one `find_tsig` finds, or would hide in the bytes as a label (the crash `tsig_verify`
    found, step 18); the buffer is left as it was. `Exchange::signed` maps it to `EncodeError::Unsignable`, not to
    `BufferFull`. The response signers do not check:
    they sign what the encoder built. `verify` takes each message of the response in order: the first must carry a TSIG
    (`Missing`), key and algorithm are the request's (`Key`), a MAC is full length (`MacSize`), the time is within
    the fudge (`BadTime`: no clock adjustment), and not earlier than the one before in the stream
    (`TimeDecreased`, as Knot's `prev_time_signed`). Unsigned messages between signed ones are accepted, up to
    `MAX_UNSIGNED` = 99 in a row (§5.3.1: a client MUST accept them); the next signed MAC covers them,
    so a changed one fails it, and `finish` refuses a stream whose last message is unsigned. An error from the server
    is `Refused` with its code and whether its MAC checked: an empty MAC (BADSIG, BADKEY from Knot) is not
    authenticated, a BADTIME or BADTRUNC verifies over the request's MAC. `verify` works on a copy of the digest and
    keeps the state of the stream only when the message passes: a refused message leaves the verifier as it was, so
    over UDP a forged answer does not stop the real one from verifying (the client keeps waiting), and over TCP the
    caller closes the connection and takes none of the stream as an answer. `Verified::Unsigned` says "not yet
    authenticated": a later signed message covers it. The caller still checks the ID and the question.
  - Tests: Knot's captures (D203: AXFR, IXFR, UPDATE signed; bad secret, unknown key, key not allowed, bad time):
    its requests verify, its responses verify, and ours, signed at its times, are its bytes; every bit of a signed
    request and response flipped, and only the ID and the case bits of the names stay valid (§4.3.2, §4.3.3); the
    algorithms against a second computation of the digest from RFC 8945 §4.3; a stream as long as the root AXFR's
    (82 messages) signed and verified, with a message dropped, repeated, swapped or changed, and with up to 99 unsigned
    messages; a real stream, Knot's signed AXFR of 1200 records of the root, five messages (`axfr-tsig-stream`),
    verified by the client and reproduced byte for byte by the signer at Knot's times, and refused with a message
    dropped or swapped; a received MAC under 10 bytes never matches (`matches`, §5.2.2.1's floor, whatever the
    prefix); fuzz target `tsig_verify`. No signed NOTIFY was captured (D203's NOTIFY recordings are unsigned): the
    request is a message like any other to sign (RFC 1996 §3.7), and step 11 tests it.
  - Rejected: TSIG in `dedens-proto` (its keys and clock are not the wire format's); MD5 (the RFC deprecates it, no
    interoperability need); `ring::hmac::verify` alone (it compares the whole tag: a truncated MAC needs the prefix
    compared in constant time); the system clock inside the crate (untestable, and the server owns its clock).

- D206 (amends D204; amended by D209, D237) The answer of a zone (`dedens-zone`, the authoritative phase): `Zone::answer(&Question) -> Answer`
  is RFC 1034 §4.3.2 as a loop over the name asked, with RFC 4592 wildcards, RFC 6672 DNAME and RFC 9471 glue, no
  DNSSEC record (D209 adds them from what the answer carries). The answer refers to the zone and copies nothing:
  a chain of links, then one end. A link is a CNAME followed or a DNAME with the CNAME synthesised from it (owner the
  name asked, the DNAME's TTL, RFC 6672 §3.1); the end is data (the `RRset` asked for, from a node or from the
  wildcard that gave it, with the closest encloser), no data, NXDOMAIN (with the closest encloser, which a proof
  needs), a referral (the cut), YXDOMAIN, a synthesised CNAME asked for, a chain that goes on out of the zone or past
  the bound (`End::Open`: the client asks again from there), or REFUSED (a name outside the zone, a class other than
  the zone's and not ANY, RFC 1035 §3.2.5). The step file's list of variants is this chain-and-end shape: a CNAME
  or DNAME is a link and not an outcome, so that a chain ending in a referral or in NXDOMAIN is one value; the call takes no
  `Limits` (those bound a load): the chain bound is `MAX_CHAIN`. `Answer::fill` writes the records into a `Message`
  borrowing the zone's names and RDATA (`Name::reborrow`, `WireRdata::reborrow`, no copy) and `Glue::encode` encodes
  it; no zone data is allocated for a query (the `Vec`s of the message are).
  - Algorithm: the name or its closest encloser, found with one bisection when the name is a node and at most two
    when it is not (`Zone::locate`), and one more for the wildcard of an absent name, whatever its depth. A node is
    found first: an authoritative one, or an empty non-terminal, answers at once, and an `Occluded` one carries the
    index of its cut, set by the loader (the outermost delegation or DNAME owner above it), so no walk finds the
    cut. A name that is no node ends the bisection where it would sort;
    every ancestor of a node is a node (D204), so its closest encloser is the ancestor it shares the most labels with
    the node before it (the apex, the first node, without a second bisection; the node before itself when it is the
    ancestor), and that node's kind says whether a cut is above the name: the cut of an `Occluded` node, or the node
    itself when a delegation or a DNAME owner. The cut is the outermost: the names below it answer as it does, a
    delegation a referral and a DNAME the synthesis (RFC 6672 §2.4: data below a DNAME is occluded). The
    bisections compare lookup keys (Layout), the name asked keyed once a step, its closest encloser's key a slice of
    it and its wildcard's that slice and `*\0`; the time is that of the key, made in one pass over the name, and 17 `memcmp` of up to
    504 bytes, with nothing allocated: a client picks the length, and a walk from the apex that looked up each
    ancestor of a name cost 120 bisections for 120 labels, 490 µs (`docs/benchmarks.md`). A node that holds only NSEC3 records and has no node below it
    is no name (RFC 5155 §7.2.8: the server acts as if its owner did not exist; Knot keeps NSEC3 records in a tree
    of their own, so its main tree has none): the builder marks it (`Node::is_proof_only`), asked for it is absent,
    and as the closest encloser of a name below it, its parent takes its place, with no more bisection when the
    parent is the apex (the label count is one less) and one more otherwise
    (a name that is not there is no closest encloser, and no NSEC3 record could prove it as one, §7.2.1). The
    trigger is the query's shape, not the zone's: any client can ask `x.<hash>.<zone>.` of an NSEC3 zone, and with
    a wildcard at the apex the answer is its synthesis, as Knot's (NSD handles the exact name only, so differs
    below it; D203 takes Knot). One with a node below it exists, as an empty non-terminal: no data for any type, the
    NSEC3 records included, and no wildcard (RFC 4592 §2.2.1). A proof-only node is no wildcard source either.
    The marking is Knot's for an NSEC3 owner one label below the apex (RFC 5155 §3, §7.1), the only place a
    conforming zone puts one; the loader warns (`WarningKind::Nsec3Owner`) of any other. For a deeper owner dedens
    still differs: an empty non-terminal that exists only for it (`<hash>.a.b.` makes `a.b.` one, D204) answers
    NODATA here, and Knot, which has no such name, NXDOMAIN with another closest encloser. Marking proof-only
    the subtrees in the builder's reverse pass would close it (TODECIDE); no client can cause it, only the
    operator's zone. An existing name, an empty
    non-terminal included, answers itself: no wildcard (RFC 4592 §2.2.1), no data when the type is absent. An absent
    name: `*.<encloser>` answers if it exists (its owner is the name asked, the case as asked), else NXDOMAIN. A
    wildcard that is itself a delegation (`*.a NS`) refers, as Knot, but for DS (RFC 4592 §4.2 leaves it undefined,
    §4.2.1 discarding the notion of treating it as data: TODECIDE). DS at a delegation is answered from the parent
    side, the zone being the parent (RFC 4035 §3.1.4.1; Knot and NSD alike); another type there, ANY included, is a
    referral.
    AA is set but for a referral and a refusal (a chain that ends in a referral keeps it: RFC 6604 §2.1, AA is the
    first owner's, and Knot does the same). The meta types AXFR, IXFR, OPT, TSIG, MAILA and MAILB are asked of the
    zone as any type (AA, NODATA): the transfer and the OPT are the server's (steps 06 and 08), not the answer's.
  - Negative answers carry the SOA with the least of its TTL and MINIMUM (RFC 2308 §3, Knot's `SOAMINTTL`); a name
    that holds only NSEC3 records, with none below it, is absent (RFC 5155 §7.2.8; both servers answer NXDOMAIN, and
    no NSEC3 as data).
  - Chains: followed in the zone up to `MAX_CHAIN` = 11 links, then `Open`. Knot stops at 5 (`CNAME_CHAIN_MAX`), NSD at
    18 (`MAX_CNAME_CHAIN`); 11 is what the resolver accepts in a response (D192), so a dedens client never refuses
    what `dedensd` sends. A name met twice ends the chain (shown once, as Knot's duplicate check). Not followed for the
    types CNAME, RRSIG, NSEC and ANY (Knot); an alias asked below a DNAME is the synthesised one. A name made past 255
    bytes or 127 labels is YXDOMAIN with the DNAME in the answer and no SOA (RFC 6672 §2.2; Knot the same).
  - ANY: one `RRset`, the lowest type but NSEC3 (RFC 8482 §4.2), Knot's choice (D203 difference 3); NSD prefers A,
    AAAA and other small types. RRSIG asked: the signatures of the first type (D203 difference 4).
  - Additional section: the A and AAAA of in-zone NS, MX and SRV targets, in answers and referrals, the A
    before the AAAA; none for a CNAME target (RFC 2181 §10.3); no apex NS in the authority of a positive answer
    (D203 difference 1, Knot). Knot adds SVCB and HTTPS records too: left to TODECIDE. An answer's addresses come
    from authoritative nodes, then, as optional data, from glue below a delegation point, as Knot does: the root
    zone's `. NS` priming answer (RFC 8109 §3) carries the root servers' addresses, which sit below `net.`'s
    delegation. The host's node decides: an authoritative node, a delegation point itself, or a node whose cut is a
    delegation (`fn address_node`, `builder.rs`) has its addresses given; one below a DNAME owner never (RFC 6672
    §2.4; Knot gives them, so `reference.rs` leaves them out of its side). An address at a delegation point is
    glue for it, as Knot gives it. It is never required, so no TC. A referral takes them by the same rule.
    The collection is bounded by what the response can hold: it stops between two hosts once the records taken
    (12 bytes at least each, and the RDATA) pass the limit `fill` is given, the requester's size or 65 535, so an
    `RRset` of 100 hosts of 200 addresses each costs a response's worth, 5 µs, and not 20 000 records, 3.5 ms; a
    host is taken once however many records name it, as first written.
    The hosts are found when the zone is built (`Node::hosts`, step 03 of the authoritative speed-up; Knot's
    `additional` of each `RRset`, set when the zone is adjusted): for each NS, MX and SRV `RRset` of an authoritative
    name and the NS `RRset` of a delegation point (an occluded name answers nothing, and the other types of a cut
    are DS and glue), the position of each distinct host's node that has addresses to give (a `u32`: `Limits::names`
    is 2²⁴, and a larger limit counts as 2³² − 1), whether the host is written in another case than its node's name,
    in which case the owner of the addresses in the answer is read from the RDATA at the host's index in the
    `RRset` (a `u32` too, as before: the name as the record writes it), and whether it is at or below the `RRset`'s
    owner (a referral's required glue): 12 bytes, in a list kept by the node that has any (8 bytes for the rest) and
    collected sparsely. `Builder::finish` finds them last, from the final kinds and keys, so a
    load, `Zone::apply` (D207), UPDATE (D216) and a secondary's transfers (D215) keep them in step, and an answer
    neither reads RDATA nor looks a host up. A host with no addresses to give is left out: it added nothing, and
    the bound above is checked between hosts as before, so the records and their order are the same. `Node`'s
    equality leaves them out, found from the rest of the zone in an order of RDATA that `RrSet`'s ignores.
    Gain on the bench machine (`docs/benchmarks.md`, D213): a root referral 6.4-6.5 → 3.8-4.0 µs (`reply_root`),
    6.6 → 4.1-4.3 µs under DO (`reply_signed`), an MX of 100 hosts of the zone 62-66 → 28 µs (`reply_mx`; 25 µs with the first form of the hosts); end
    to end, the CPU a query at the common rate 12.5 → 11.7 µs (`authoritative`) and 13.6 → 12.7 µs
    (`authoritative-dnssec`), Knot's flat or up (measured with a first form of the hosts, 40 bytes each with a copy
    of the name). Cost: 8 bytes a node and the hosts' lists, the RSS of the signed `big.example.` 230.4 → 233.4 MB
    and of the root zone 26.6 → 27.0 MB; loads up to 8 % longer (`load_dedens`; 2 to 7 % the others). The 12-byte
    form saves 0.8 MB of the signed zone over the first (the node's 8 bytes less, 1.8 MB by its count of nodes, are
    less once the allocator rounds), and costs `mx-auth` 2.7 µs and `mx-cut` 3-5 µs on the bench machine's x86, not
    on Apple silicon. Not explained: the fastest `mx-auth` run is 17 µs with the first form and 24.5 with this, so
    the data's placement moves it more than the instructions; a variant that reads the list without the slice per
    type measured the same or slower; the machine has no profiler.
    Proof: every answer test, Knot's captures and the harness's 1000 answers against Knot unchanged; the property
    test of `tests/additional.rs` checks the hosts found at build against a lookup of each host when asked
    (`looked_up`, this rule) over generated zones: hosts in and out of the zone, at the apex, below a delegation or a
    DNAME, matched only by a wildcard, written in another case, with a short limit, once loaded and after a
    changeset and an UPDATE to another zone.
    Rejected: the hosts per `RRset` (16 bytes more for each, where a node holds them for its few NS, MX and SRV
    sets); a table beside the nodes (spares the 8 bytes a node for a search in each
    answer); a copy of each host's name (only one written in another case needs it, and the RDATA holds it: 24 bytes
    in each host, and an allocation for each one written in another case); the places of the A and AAAA `RRset`s rather than the node's (a pointer into the node each, for an
    index the answer does anyway).
  - Allocations (step 05 of the authoritative speed-up): `Answer::fill` copies no name. A record's owner is the
    zone's name reborrowed: the zone holds its names boxed, so a clone was an allocation a record, 13 of a root
    referral's 16. The NSEC proof of an absent name finds `*.<encloser>` by its key, as the wildcard is found, and
    the NSEC3 next closer name is a suffix of the name asked, borrowed (D209). Each section is reserved for an
    `RRset` and its signatures, the proofs for a record and its signature each, the additional section for an A and
    an AAAA a host (each signed under DO) up to the records the limit holds; the addresses' signatures follow from a
    second walk of the hosts given, where a `Vec` gathered them apart. A reply allocates its question and each
    section it fills, once: 2 for an answer, 3 for a referral (was 16), and one growth more for a signed referral
    or name error, the authority filled with the NS or SOA first and grown once for the DS or the proofs
    (`dedens-server`'s `tests/allocations.rs`). On the bench machine, with mimalloc, a referral takes 0.5 to 0.6 µs
    less, a signed name error 0.15; a host of 100 A and 100 AAAA (`mx-many`) 0.1 µs more, as the room reserved
    for the records 1 232 bytes hold grows twice. End to end, below the noise: the bench's mix is mostly answers,
    which allocated 2 or 3 times already (docs/benchmarks.md, step 05).
    Rejected: a `Message` reused per thread for the 2 or 3 left (about 20 ns each with mimalloc): a message borrows
    the zone and the query for one reply, so its `Vec`s kept across replies need their lifetimes erased, and a
    panic caught mid-reply (D121) leaves one half filled; `SmallVec` or arrays for the sections, a dependency or a
    bound for the same few.
  - Referral (RFC 9471): NS in the authority, glue first for the servers inside the delegated domain (required), then
    the other servers' addresses in the zone, glue below another cut included (RFC 9471 §2.2; optional). TC is set
    only when required glue does not fit (§3.1: a response without in-domain glue is useless); optional glue is
    dropped whole by `encode_truncated` without TC, as Knot. NSD's cut of the additional section is compared by TC
    alone (D203 difference 7); its additional section is checked to be a subset of ours, since it adds less (no SVCB,
    apex NS hosts' addresses with the NS it adds).
  - Layout, amending D204: the nodes are a sorted `Vec`, searched by bisection, not a `BTreeMap`: the map's lookup
    with a name of the query's lifetime ties the node it returns to that lifetime, and the answer must keep it for the
    zone's. Cost (`lookup_*` in `benches/zone.rs`, 100 000-record zone, one name): 215 ns against 196 ns for the
    map, 10% more; a load of 63 ms and 47 MB is the same. The predecessor in canonical order is the previous index.
    Each node has a lookup key (`Name::key`, step 02 of the authoritative speed-up): its labels from the root,
    lowercased, each ended by a 0 byte, the bytes 0 and 1 escaped as `1 1` and `1 2`, so `memcmp` of two keys is
    RFC 4034 §6.1's order, stopping at the first byte that differs. `Name::cmp` pairs labels to compare them and
    lowercases bytes that differ; it was most of a lookup. The keys are one buffer and an offset per node
    (`Keys`), built by `Builder::finish` with the nodes, so a load, `Zone::apply` (D207), UPDATE (D216) and a
    secondary's transfers (D215) keep them in step. Gain on the bench machine: lookups 2 to 8 times faster, 1.9 to
    2.2 µs less CPU a query, 1.12 to 1.14 times the rate; cost: 2.2 % more memory for the signed 268 362 records
    (5 MB), loads 1 to 5 % slower (`docs/benchmarks.md`). Proof: the §6.1
    property test (`crates/dedens-proto/tests/dnssec.rs`) checks the keys' order with case, bytes 0 to 3 in labels,
    the root, names cut to 255 bytes (about 25 labels as drawn, 127 only by luck), and pairs that differ only by a
    root-most label that is the other's cut short or with a byte more, Knot's failure; `name.rs`'s tests check
    Knot's counterexample and names of 127 labels that differ in one; `Keys::new` asserts in debug builds that the
    nodes' keys are in order, which every test zone and the fuzz targets then check; the answer tests and Knot's
    captures are unchanged.
    Rejected: Knot's `knot_dname_lf` as it is (its 0 byte ending a label is not escaped, so `a\000.` sorts before
    `x.a.`, which canonical order puts first); keys of length-prefixed labels (`b` sorts before `ab` by `memcmp`);
    a key boxed per node (an allocation more each, and a pointer to follow per comparison).
  - Test data: RFC 1034 §6.2 on the §6.1 root zone, RFC 4592 §2.2.1 and RFC 6672 §2.2, §6 examples
    (`crates/dedens-zone/tests/answer.rs`), and every answer captured from Knot and NSD for each zone of D203
    (`reference.rs`), by D203's rules (with DO too since D209), Knot's answer (NSD's
    for the ISI zone, which Knot refuses), the names of RDATA compared lowercase (both servers lower them; `Record`'s
    equality ignores case there, strings and the rest are exact), owners as asked (as stored for NSD). Fuzz target
    `zone_answer`; bench `answer_zone`, `reply_zone`, `reply_mx`, `reply_ptr`, `reply_root` (answers 0.25-1.3 µs,
    replies 0.3-1.3 µs on the 100 000-record zone; a root referral 5.7 µs, 15 allocations, 2 since step 05;
    names of 120 labels 6-12 µs and a DNAME chain that grows a name 65 µs, which were 490 µs and 23 µs with the
    walk from the apex and 370 µs and 3.5 ms searched from the name up; an MX of 100 hosts of 200 addresses 5 µs,
    which was 3.7 ms), and the proptest of `tests/lookup.rs` against the RFC's search label by label.
  - Rejected: following chains without bound (a loop is an infinite reply); Knot's 5 (a resolver of ours would
    take the chain for one it must ask again); every `RRset` for ANY (RFC 8482); TC for any glue that does not fit
    (resolvers would fall back to TCP for nothing, RFC 9471 §3.1); a wildcard for an empty non-terminal (RFC 4592
    §2.2.1); authoritative addresses only in an answer (the first choice of review round 1: the root's priming
    answer lost its servers' addresses, which RFC 8109 §3 has a resolver expect).

- D207 (amends D204; amended by D231) Zone differences and the journal (`dedens-zone`): a `Changeset` is the difference between two
  versions of a zone as RFC 1995 §4 sends it: the old and the new SOA record and the records removed and added, each
  with its owner, class, TTL and RDATA, RRSIGs as ordinary records. `Changeset::new` checks what the sequence needs:
  both ends SOA, one owner and class, the new serial ahead of the old by RFC 1982 §3.2, no SOA among the rest.
  `Zone::diff(&old, &new)` lists what changed: an `RRset` is compared as a set of RDATA (the order of a file is no
  difference, RFC 2181 §5), one whose TTL changed goes whole and comes again (an `RRset` has one TTL, §5.2), the
  rest as the records that differ, as Knot does (`diff_rrsets` in `src/knot/zone/zone-diff.c`: the records with no
  match removed, those with none added). `Zone::apply(&changeset, &Limits)` (D231: `Zone::splice` where it can)
  builds the next version through the
  `Builder` seeded with the old one, so every check of a load runs again, on the whole zone, and the `Zone` it
  returns is as if loaded: it refuses a changeset whose old SOA is not the zone's (`WrongVersion`) and a record to
  remove that is not there (`RemoveAbsent`, RFC 1995 §4), each with the changeset's record number as its line; a
  record is removed by owner, type and RDATA, its TTL ignored (RFC 1995 §4 sends the sender's TTL, which may not be
  the receiver's). The cost is a copy of the zone's nodes (D204: a version never changes; the copy is O(zone) per
  change, to be measured with the serving stage). A name is the same in another case (`Name` compares so), so a
  change of case alone is no difference. `Changeset::condense(next)` is RFC 1995 §6's net difference of two
  consecutive changesets: a record added by one and removed by the other cancels, as Knot's `changeset_merge`
  (`src/knot/updates/changesets.c`) does by adding the second's removals then its additions with its check; the
  result applied to a zone equals the two in turn. `Serial` (RFC 1982) is in `dedens-proto`: RRSIG validity
  (D73) and cookie timestamps (D113) use it in place of their own arithmetic.
  - The journal, `dedens_zone::journal::Journal`, is one file per zone, at a path the caller gives (its directory
    writable: a rewrite goes through the path with `.tmp` added). Append-only: an 8-byte header `dedensj1`, then
    a record per changeset, `length` (u32), `CRC-32` (u32, ISO-HDLC, of the length and the payload), the payload
    being the RFC 1995 §4 sequence in wire form (names uncompressed): old SOA, removed, new SOA, added. Each record
    starts from the serial the one before ends at, so the file is a chain, which `changes_since(serial)` walks:
    the changesets from a serial to the last version, none for the last, and `None` when the serial is older than
    the first, unknown or ahead, so that the caller sends the whole zone (RFC 1995 §4). The whole file is read into
    memory (bounded by the limits) when the journal is opened, and kept.
  - Durability: `append` writes the record and `fsync`s the file before it returns, and changes nothing in memory
    until then; the journal never reports a changeset done that a crash would lose. A crash in the middle of a
    write leaves a torn record (cut short, or its length past the end): `open` finds it, cuts the file there and
    syncs, and the changesets before it are kept. A bad CRC, a payload that is no changeset or a record that does
    not follow the one before ends the file there too, and everything after it is lost with it (a record after a
    hole is no use to an IXFR, and bytes after a bad one cannot be told from noise); the bytes cut are counted
    (`discarded`). A file with another header is refused and left, never overwritten; one over 2^30 bytes
    (`MAX_FILE`) is not read. Dropping the oldest changesets, clearing, and making the file write the kept ones to
    `<path>.tmp`, `fsync`, rename over the journal and `fsync` the directory: a crash leaves the old file or the new
    one, and a leftover `.tmp` is overwritten by the next rewrite. A write that fails poisons the journal
    (the file's state is unknown after a failed `fsync`): it refuses until it is opened again, which reads the file.
    The calls block: the caller runs them off the thread that serves queries. The crate does file I/O for the
    journal only; loading stays free of it (amends D204).
  - Limits (`JournalLimits`, a test each): 100 MiB of file and 20 changesets, the oldest dropped until the new one
    fits. Knot keeps both, `journal-max-usage` 100 MiB and `journal-max-depth` 20 (`src/knot/conf/schema.c`); NSD
    keeps `ixfr-size` 1 MiB and `ixfr-number` 5 (`IXFR_SIZE_DEFAULT`, `IXFR_NUMBER_DEFAULT` in `ixfr.h`) and drops
    the oldest until the new one fits (`zone_ixfr_make_space` in `ixfr.c`); BIND bounds the size only, twice the
    zone's by default, 4096 bytes at least (`max-journal-size`, `lib/dns/zone.c`, `DNS_JOURNAL_SIZE_MIN` in
    `lib/dns/include/dns/journal.h`). A changeset over a limit alone is not kept and empties the journal
    (`Stored::TooBig`, NSD's `ixfr_store_cancel`): its predecessors would end at a version that is not kept, and a
    client behind it is sent the zone. `MAX_FILE` 2^30 is the read bound, below BIND's `DNS_JOURNAL_SIZE_MAX`
    (`INT32_MAX`).
  - Against the prior art: BIND's journal rewrites a header in place and syncs twice per transaction
    (`dns_journal_commit`, `lib/dns/journal.c`); an append of one `fsync` and a self-checking record needs no header
    update, and a torn record is told by its CRC. Knot's journal is an LMDB database (`src/knot/journal/`, which
    also merges old changesets into a zone-in-journal); NSD writes one IXFR file per version (`ixfr.c`); neither is
    a file of one writer to link without a database or a second format.
  - Test data: the zone of RFC 4035 appendix A and small zones of `crates/dedens-zone/tests/util.rs`, each version
    the one before with a change written next to the test; the journal file as a crash leaves it, cut at every byte
    of its last record and flipped at every byte of each. `fuzz/seeds/example.journal` is a journal of three
    versions of the RFC 4035 zone, made again with `DEDENS_WRITE_SEED=1 cargo test -p dedens-zone fuzz_seed`. Fuzz
    target `journal_read` (reading, then writing again what was read). The root zone at two serials and the IXFR
    Knot 3.6.2 sent between them (D203, `tests/captures.rs`): Knot's changeset applied to the older zone gives the
    newer, the difference of the two zones is Knot's (the same records removed and added), and a journal of it
    reopened takes the older serial to the newer.
  - Rejected: a changeset applied in place (D204); a database for the journal (a dependency for a log that is
    written once and read whole); a header rewritten per append (BIND: two syncs, and a crash between them needs
    recovery logic); a CRC-less record with a length only (a flipped byte in a name would apply a wrong change); a
    record after a refused one kept (a hole breaks the chain); one `Changeset` per RRset (RFC 1995 §4's sequence is
    per version); keeping a changeset over the limit alone and dropping the rest (the oldest of a chain is what
    goes first, NSD).
- D208 (amends D41, D54, D55, D91, D99; amended by D211, D214, D215, D216, D217, D221, D224, D227) The authoritative stage (`Stage::Authoritative`, `dedens_server::Authoritative`; `dedensd`'s
  `authoritative` stage): `dedensd` answers the zones it is the authority for, from `dedens-zone`'s `Zone` (D204,
  D206), in the same pipeline as its other stages (the phase's choice 1: no second binary). The stage holds its
  zones as `Arc<Zone>` sorted by apex in canonical order (RFC 4034 §6.1), no apex twice (`Duplicate`); the zone of a
  name is the one whose apex is the longest it is at or below (RFC 1034 §4.3.2 step 2), found by a bisection per
  label the name shares with the zone before it, without allocating. Not the recurse stage's local zones (RFC
  6303, D195) as the model: the first match, and an allocation. A DS query (and only DS) is looked up in the zone of
  the name's parent first, and in the zone of the name itself when no zone is the parent's: the DS of a delegation
  belongs to the parent (RFC 4035 §3.1.4.1), so a server of both zones answers it from the parent as Knot
  (`process_query.c`) and NSD (`query.c`) do. A server of the child alone answers NODATA with the child's SOA, as
  Knot does: RFC 4035 §3.1.4.1 asks for this from a server without recursion, and one with recursion may resolve
  the DS instead (BIND does); passing it on would leak the name, so the stage answers (docs/TODECIDE.md, "Recursion
  from the zone's cut").
  - In the pipeline (choice 2, BIND's `allow-query` against `allow-recursion`): authoritative stages open it, and
    `dedensd` places one first or refuses the configuration. The checks before the stages stay: FORMERR, NOTIMP,
    BADVERS, AXFR and IXFR REFUSED (D41; D214 answers those of a zone's apex), the rate limit and cookies (D113); then a zone answers its names to every
    client, AA set (RFC 1034 §4.3.2), whatever RD says, and the access lists (D91) apply only to the queries the
    zones pass on, with their action (REFUSED with EDE 18, or nothing). With such a pipeline `Pipeline::denial` is
    `None` and `Pipeline::drops` false, so that no transport drops a client before the zones see it; the same for
    `Pipeline::silences`, which DNSCrypt asks where D99 had `denies`: a client denied is not read, sealed or not,
    unless zones answer every client, for whom the packets are opened and the queries the zones pass on denied as
    by every transport (`Pipeline::denies` stays for the ODoH proxy's requests, which are no queries the zones
    answer). One exception: the DNSCrypt certificates, answered outside the pipeline and its rate limit (D99), stay
    silent over UDP to a client `Pipeline::denies` refuses, whether zones are served or not; with zones every source
    could otherwise have them, up to 512 bytes for a query of 50, reflected at a victim. Such a client fetches them
    over TCP, where its address is proven, and then queries over either carrier. A name of another class than its
    zone's passes on, and no other: the zone refuses any name it is not the authority for. A referral never passes
    on: a client that asks with RD and may recurse gets it, with no AA, as it does from Knot and NSD; BIND instead
    resolves it from the zone's own NS and glue for a client `allow-recursion` permits (docs/TODECIDE.md, "Recursion
    from the zone's cut"). With no stage
    after, a name outside every zone is REFUSED, as D41's query no stage answers. A stage placed after another
    stage still answers, but with the access lists not applied to its answers (`Stage::Authoritative`'s docs);
    `dedensd` refuses such a pipeline. A chain that leaves the zone (`End::Open`: a CNAME to a name outside it) is
    answered with the links so far, AA and RA as for any answer, to a recursive client too: it asks for the target in
    a second query, as it does of any authoritative server (the continuation is TODECIDE's, with the above).
  - RA (RFC 1035 §4.1.1, "recursion available"): set on every reply as D41 says when no authoritative stage opens
    the pipeline, so a forwarder replies as before; with one, only when a forward or recurse stage follows and the
    access lists permit the client (`Client::with_recursion`). An authoritative server alone sets none, as Knot and
    NSD; BIND sets it for the clients `allow-recursion` permits. A cache hit follows the same rule: the stored
    response carries RA, and `look` clears it for a client without recursion.
  - The reply: `Answer::fill` (D206) into the message `Client` writes, limited to what the client can take, encoded
    by `Glue::encode`: TC when the glue a referral requires does not fit (RFC 9471 §3), the client's EDNS, cookie and
    padding as for any reply. AA as the answer has it (`Client::authoritative` keeps setting it for the plugins,
    D54). Counted by `dedensd_authoritative_answers_total{kind}`, `kind` the end of the answer: `data`, `nodata`,
    `nxdomain`, `referral`, `yxdomain`, `synthesized`, `open`.
  - Cost: one answer from the zones, measured (`benches/server.rs` `authoritative`, `docs/benchmarks.md`): 0.3-0.7
    µs and 2 to 4 allocations for data and NXDOMAIN, 6 µs and 17 allocations for the root's referral to `com.` (3
    since D206's step 05, which copies no owner name); a
    hit is 0.1 µs. No D117 budget counts it: a budget bounds the upstream work a client sets off, and a zone's answer
    sets off none; RRL (D113) bounds what it reflects.
  - Configuration: `type: authoritative`, `zones:` a list of `{name, file}`, at least one and at most `MAX_ZONES`
    10 000 (D115; Knot, NSD and BIND bound none, NSD serves millions from its `zonelist`: past ten thousand a catalog
    of zones, RFC 9432, is the tool). A zone file, and each file it includes, is a regular file (opened with
    `O_NONBLOCK`, so a FIFO is refused, not waited on, as D128's files) of at most `MAX_ZONE_FILE_BYTES` 2^30 bytes,
    the most RDATA a zone holds (the text is read whole, its size checked before it is read and the buffer that
    size; Knot's `zs_set_input_file`, NSD's `zonec_read`, BIND's `isc_lex_openfile` stream it without a bound), its
    records bounded by `dedens_zone::Limits` (D204, `$INCLUDE` 8 deep). The memory of a load is the zone file's text
    and that of the `$INCLUDE` chain below it, at most nine files of 1 GiB; one zone loads at a time; the zones kept
    are bounded by `Limits` each and by the operator's files together, which D115's count of zones does not bound
    further. `$INCLUDE` reads a file inside the directory of the zone file only, after resolving symbolic links and
    `..`: a zone file cannot make `dedensd` read another file it can (RFC 1035 §5.1 leaves the path to the server;
    Knot and BIND take any path). The resolving and the opening are two steps: a link swapped between them in the
    zone's directory gets out, which takes a user that writes in it, who writes the zone (docs/TODECIDE.md: Linux's
    `openat2` with `RESOLVE_BENEATH`). A record without TTL before any `$TTL` gets 3600 s (RFC 2308 §4; Knot's
    `default-ttl`, NSD's `DEFAULT_TTL`; BIND takes the SOA's MINIMUM). Zone files are among the files read again as
    the user after a drop (D122): one the user cannot read refuses the start, at the check. Each build warns of a
    zone served below another that has no NS at its apex: the parent then answers NXDOMAIN, with AA, for the apex of
    its child, which RFC 8020 resolvers take for the whole subtree (Knot does the same; NSD answers NODATA from its
    shared tree).
  - Reload (amends D55): the zones live in the `Store` of the lists (D120), by apex and file, with the `Stamp` of
    the zone file and of each file it included, a link followed as well as its target (a link retargeted shows), a
    file that was not read, whatever the cause (a read that failed for a reason of the moment must not make the zone
    skipped), with none. A reload loads again only the zones whose files changed, and keeps
    the same `Arc` for the others; the new stage is swapped in with the pipeline. A zone that fails to load while
    `dedensd` serves keeps its last version, the error logged and counted (`dedensd_authoritative_loads_total
    {result="error"}`), and the other zones and the rest of the configuration are reloaded: one broken file of ten
    thousand zones does not hold the others back. The files of the failed load are kept: while none changed,
    the next reloads serve the last version without loading again, uncounted and unlogged (`debug!`), so that a
    broken file of ten thousand zones costs a stamp per file, not a parse, at each SIGHUP. Knot
    (`src/knot/events/handlers/load.c`) and BIND (`zone_postload`, `lib/dns/zone.c`) keep serving the zone's old
    version too. A zone that never loaded (at the start, or new to the configuration) fails the start or the reload
    as D55's files do. Gauges `dedensd_authoritative_serial{zone}` (the serial served) and
    `dedensd_authoritative_zones`, both set when a reading ends, from the zones kept: a zone no longer configured
    reads serial 0, the `metrics` recorder having no call to remove a series; every load logged with zone, file,
    serial and records (`info!`). The start and each reload log the zones every client can query (count and the
    first twenty apexes), and the warnings about `access` (D91) say that its lists apply to the names outside the
    zones only: a zone has no `access` of its own (docs/TODECIDE.md). Who may transfer, notify or update a zone,
    and the signed requests the zones pass on, are D211's.
  - Closes the question of a private domain `dedensd` answers for (aardvark-dns, CoreDNS's `cluster.local`): its
    zone file in an authoritative stage gives NXDOMAIN with AA and the SOA to unknown names, never sent upstream.
    Zone files are no plugin's (amends D54): the stage, not a plugin, answers from them. A `zone:` option on hosts
    waits for the Kubernetes stage, which may need names a stage after the zones makes.
  - Tests: `crates/dedens-server/tests/authoritative.rs` (AA whatever RD, NXDOMAIN with its SOA, a referral without
    AA, REFUSED outside the zones with no later stage, AXFR still refused, RA only for the clients recursion serves,
    on a cache hit too, the names outside the zones forwarded for permitted clients only, a referral never passed on
    to recursion, the DS of a delegation from the parent zone when both are served, at the root, in another case,
    with three nested zones and below a cut of the parent, the class ANY answered); `dedensd`
    (`apps/dedensd/tests/authoritative.rs`: answers with AA from the RFC zones of `testdata/zones/`, a reload that
    loads the zone changed and keeps the one that fails, no query dropped across a reload, a client denied answered
    for the zones over DNSCrypt, over UDP and TCP, and the certificates over TCP only for it, the warning of a zone
    its parent does not delegate; unit tests of the store, the `$INCLUDE` confinement and its links, the bounds, a
    file that is no regular one, a failed load not tried again, the gauges kept by a reload that failed); `dedens-sim`
    (`tests/authoritative.rs`): `dedensd` recursing from the root through four `dedensd` authoritative servers of the root zone of RFC 1034 §6.1
    (`testdata/zones/rfc1034_root.zone`) and `ISI.EDU.` of RFC 1035 §5.3 (D133). Fuzz: `serve_query` runs an
    authoritative stage before a forward stage with every client denied: a reply checked, nothing sent upstream.
  - Rejected: the access lists before the zones (an authoritative server must answer the Internet, and a resolver
    beside it must not); RA on every reply (it tells a client recursion it will not get); a reload refused whole by
    one zone (D55 as it was: a zone file edited mid-save blocks every other change); several authoritative stages
    in `dedensd` or one after another stage (zones answer before the cache: a cached copy of a zone's answer would
    outlive a reload); a zone file reread without a change of its stamp (D120 already tells it).
- D209 (amends D203, D204, D206; amended by D235) Pre-signed DNSSEC answers (`dedens-zone`, the authoritative phase): a zone signed
  elsewhere is served as given, its signatures and its denial chain in every answer to a query with DO (RFC 4035
  §3.1, RFC 5155 §7.2); dedens signs nothing and checks no signature (out of the phase's scope). `Answer::fill`
  takes the requester's choice as a `Dnssec` (`Dnssec::asked(query's OPT)`, RFC 3225 §3), not from the
  response's OPT record, which a server writes after the answer: a caller cannot forget DO and still compile.
  - Storage, amending D204: the RRSIGs were already kept by node and by the type they cover (`Node::signatures`).
    The builder (`Zone::load`, and `Zone::apply`, which builds again) adds a `Denial` index
    (`crates/dedens-zone/src/denial.rs`) of the chain the apex names: NSEC3 for an NSEC3PARAM of flags 0 (RFC 5155
    §4, §4.1.2; the first one; NSEC3 records of other parameters are a chain on its way in or out, ignored), else
    NSEC for an NSEC, else none (unsigned, or signatures without a chain: RRSIGs given, no proof). NSEC: the places
    of the nodes holding one, in canonical order, so the record covering a name is a bisection of the nodes and one
    of the places (Knot walks back from the predecessor). NSEC3: each record's owner hash, decoded from its label,
    with its node's place, sorted by hash, 32 bytes a record (`(Hash, usize)`: 20, 4 of padding, 8). The records
    stay in their nodes (proof-only nodes, D206) and an answer borrows them as any other. Each node that can be an
    answer's name also keeps its `Links` (`Node::nsec3`, 8 bytes, two `NonZeroU32` places: a `Node` is 80, was 72): the
    place of the record of its own hash, and of the one covering the hash of its wildcard, found at load by hashing
    the name and `*.name` (`nsec3_hash`, the validator's) and bisecting the chain. A query then hashes the next
    closer name only, the one name it proves absent that is no node, and finds the closest provable encloser's
    record, and the cover of its wildcard, in the nodes: an encloser without a record (an empty non-terminal of an
    opt-out chain, RFC 5155 §7.1) leads to its parent's. No proof builds a name: NSEC's cover of `*.<closest
    encloser>` is found by its key, NSEC3's next closer name is borrowed from the name asked (D206, Allocations).
  - Load checks, errors that refuse the zone as D204's: each NSEC names the owner of the next NSEC in canonical
    order, the last the apex (RFC 4034 §4.1.1); each NSEC3 of the chain's parameters, one label below the apex,
    names the next hash, the last the first (RFC 5155 §7.1): `ErrorKind::BrokenChain` at the first broken link. An
    NSEC3PARAM of a hash other than SHA-1 is `ErrorKind::Nsec3Algorithm` (§4.1.1: no proof can be chosen with a
    hash the server lacks). Iterations above 0 load with `WarningKind::Nsec3Iterations` (RFC 9276 §3.1 asks for
    0, §3.2 lets validators call high counts insecure): each name hashed costs 1 + iterations SHA-1 blocks, the
    operator's choice: an NSEC3 NXDOMAIN with DO 0.98 µs at 0, 2.0 µs at 12 (`docs/benchmarks.md`). Above
    `Limits::nsec3_iterations`, 150 by default, the chain is refused, `ErrorKind::Limit` of
    `Bound::Nsec3Iterations`: 150 is D74's cap, the one number of the project (Unbound 1.26's
    `val-nsec3-keysize-iterations`, 150 for every key size; BIND 9.21's `DNS_NSEC3_MAXITERATIONS` is 50). RFC
    5155 §10.3 gives a zone owner a "MUST NOT" above 2500 (for the largest keys, 150 and 500 for 1024 and 2048 bits): a zone
    over 150 is served by NSD up to 65 535 and by Knot 3.6 up to 256 (`CONF_NSEC3_MAX_ITERS`,
    `src/knot/zone/contents.c`), and would not validate at Unbound, so the bound guards the
    server, not the zone's keys (not read, so not the table's lower rows), and an operator who follows the RFC's
    500 sets `Limits::nsec3_iterations`. A zone a third party supplies (a transfer) could otherwise make each
    query hash 1 + 65 535 blocks, 6 ms. The load pays it too, and so does every `Zone::apply`, which builds the
    zone again: names × 2 × (1 + iterations) SHA-1 blocks, 2.7 s for 100 000 names at 150, 7.6 minutes for the 2²⁴
    names `Limits::names` allows (`docs/benchmarks.md`; `docs/TODECIDE.md` asks for the links of the names a
    change leaves alone to be kept). A NSEC chain is also checked for the name each NSEC is owned by: an
    authoritative name (not an empty non-terminal, not below a cut: a delegation's NS, and its DS, are the parent's) without an NSEC is
    `ErrorKind::MissingNsec` (RFC 4035 §2.3): the NSEC covering it would prove it absent, while its answer is
    data. A name holding only NSEC3 records and their RRSIGs is not asked for one: it is a link of the NSEC3
    chain an NSEC zone is gaining or losing, whose NSEC chain is the one being served (RFC 5155 §10.4, §10.5:
    both chains are in the zone through the rollover, and the NSEC3 records have no NSEC). A DNSKEY or an RRSIG at
    the apex with no chain named (no NSEC at the apex, no NSEC3PARAM of flags 0) loads with
    `WarningKind::SignedWithoutChain`: the answers carry signatures and no proof (RFC 4035 §3.1.3, RFC 5155
    §4.1.2); unsigned zones, the first use, say nothing. Not checked: the signatures (they expire, so a
    load would refuse a zone the signer is about to replace; each resolver's validator checks them; Knot
    validates only when configured, `dnssec-validation`), nor that every name has its NSEC3 (an opt-out chain
    leaves names out by design, RFC 5155 §6: a name a signer's bug left out makes a proof a validator refuses,
    and the answer stays an answer), nor an NSEC's type bitmap.
  - Selection, Knot's (`nsec_proofs.c`), from what the answer records (the match, the closest encloser, the
    wildcard source). Each `RRset` of the answer and authority sections is followed by its RRSIGs; the CNAME a
    DNAME synthesises has none (RFC 6672 §5.3.1), nor a referral's NS and glue (RFC 4035 §2.2). NODATA: the SOA
    and its RRSIG, both at min(TTL, MINIMUM) as D206, then the NSEC of the name, the covering one for an empty
    non-terminal (RFC 4035 §3.1.3.1); with NSEC3 the record of the name (RFC 5155 §7.2.3), else the closest
    provable encloser proof from its parent (§7.2.4: DS at an unsigned delegation of an opt-out chain, or an empty
    non-terminal only such delegations make). NXDOMAIN: the NSEC covering the name and the one covering
    `*.<closest encloser>` (§3.1.3.2); with NSEC3 the closest provable encloser proof (its record and the one
    covering the next closer name, §7.2.1) and the record covering its wildcard (§7.2.2). Wildcard answer: the NSEC
    covering the name (§3.1.3.3), the NSEC3 covering the next closer name (§7.2.6); wildcard NODATA adds the
    wildcard's own record (§3.1.3.4, §7.2.5). A wildcard met by a CNAME of the chain gets its proof too. Referral:
    the DS and its RRSIG for a signed child, else the NODATA proof of the cut, under NSEC3 an opt-out cover (RFC
    4035 §3.1.4, RFC 5155 §7.2.7). A name that is only an NSEC3 owner is absent (D206) and proven so (§7.2.8). A
    record named by two proofs appears once. Additional addresses carry their RRSIGs, after all the addresses.
  - Truncation: proofs and RRSIGs are in the answer and authority sections, where any loss sets TC
    (`Message::encode_truncated`; RFC 4035 §3.1.1: without them an answer is bogus), so a response too small for
    them is TC and asked again over TCP. An address's RRSIGs are optional: dropped first, whole, without TC
    (§3.1.1). The step's "whole RRset and RRSIG pairs" applies to the additional section only: in the others
    the requester discards what TC marks (RFC 2181 §9), as D206.
  - Test data: RFC 4035 Appendix B (B.1-B.8) and RFC 5155 Appendix B (B.1-B.6) reproduced from the Appendix A
    zones (`crates/dedens-zone/tests/signed.rs`), the responses read from the RFC text, with D203 difference 1
    applied to them (they have NSD's apex NS) and RFC 5155 B.6's RRSIG read with its missing parenthesis. Every
    answer with DO to the questions captured for the RFC 4035 zone, the root zone and `nsec3_signed` (D203) is
    validated by `dedens-dnssec` from the zone's own DNSKEY (the root's: its trust anchor), the zone answering what
    the validator asks. `nsec3_signed` is the one NSEC3 chain a real signer made: `just capture-signed`, once,
    has Knot's `kzonesign` sign `testdata/zones/nsec3_source.zone` (RFC 5155 Appendix A's names, with a DS, an
    opt-out insecure delegation, a wildcard, an empty non-terminal and a CNAME) with ECDSA P-256, NSEC3 of 0
    iterations, no salt and the opt-out flag, at the pinned time 2026-05-28 20:26:40 UTC (new keys each run, so
    the files are frozen: not in the default stages), and both servers answer it; the validator runs at that time,
    and each captured question has its verdict, given in the test and checked as such (every NSEC3 of Knot's chain
    has the opt-out flag, so only the DS of the opt-out delegation, an NXDOMAIN, and a wildcard's answer or NODATA are
    `Insecure` by opt-out, as RFC 5155 §6 says; the others are `Secure` or a referral). The validator is a known gap
    where a name is an empty non-terminal made only by opt-out delegations: its NODATA has the cover of the next
    closer name with the opt-out flag and no cover of the wildcard (RFC 5155 §7.2.4), which `denial::prove` calls
    `WildcardNotDenied`, where Unbound calls it insecure (`docs/TODECIDE.md`); `tests/signed.rs` shows the answer
    and the verdict as they are, and the walk of the closest provable encloser over several levels of such names.
    RFC 5155's keys are of 512 bits, below what `dedens-dnssec` verifies (D71): its answers, the other zones', and
    a proptest over names of both zones and below them are checked by `denial::prove`, the validator's set logic without signatures. The
    proptest also holds each answer to two properties: the message without DO is the message with DO less its
    RRSIG, NSEC and NSEC3 records and a referral's DS, and with DO every `RRset` of the answer and authority
    sections has its RRSIG but a referral's NS, glue and the CNAME a DNAME made (RFC 4035 §3.1.1, §3.1.4, §4.3);
    the first also in the fuzz target `zone_answer`. Both are stated of the answer unsized (`MAX_MESSAGE_LEN`):
    under a small UDP size the records of DO truncate the answer sooner (Truncation above), so the two answers
    no longer differ by them alone. Knot's DO answers compared by D203's rules (`reference.rs`,
    its differences 6 and 8: where Knot's additional section stops short, it is the first records of ours, in
    order). Checks in `tests/checks.rs`; fuzz target `zone_answer` asks every name with and without DO; bench
    `reply_signed`.
  - Rejected: validating signatures at load (above); hashing no node at load, as first written (an NXDOMAIN
    hashed the closest encloser, the next closer and the wildcard, 4.75 µs at 12 iterations against 2.0 µs now:
    the load pays two hashes a name, 134 ms for 100 000 names before, 167 ms after, at 0 iterations, and 0.5 MB
    more peak memory; the answer to a query, the part an attacker chooses the names of, pays one); keeping each
    node's 20-byte hash (a `Node` 40 bytes larger with the wildcard's, and a bisection of the chain each query) for
    the place of its record (8 bytes for both, and no bisection); a tree of NSEC3 records apart, as Knot's (D206
    keeps them in proof-only nodes, found by the same bisection); Knot's walk back to the previous NSEC (a
    bisection is bounded whatever the zone); refusing iterations above 0 (a zone still at 10 must be servable); a
    bound of 2500, the RFC's (first written: a load of 2500 iterations hashes a 100 000-name zone in 45 s, and
    D74's validator calls a zone above 150 insecure); a bound of BIND's 50 (a server holding a zone of 100 for a
    1024-bit key follows the RFC and Unbound).

- D210 (amends D204; amended by D215) The transfer client (`dedens_net::transfer`, the authoritative phase): what a secondary asks
  a primary. `soa(io, primary, zone, key)` asks for the zone's SOA over UDP, once, and again over TCP when the
  response is truncated (RFC 7766 §5), within `SOA_TIMEOUT`, 10 s (NSD's `XFRD_UDP_TIMEOUT`, `xfrd.c`; Knot waits
  5 s, `tcp-remote-io-timeout` in `src/knot/conf/schema.c`); its response must have the AA bit. `transfer(io,
  primary, zone, from, key, &Limits) -> Transfer` asks over TCP for an IXFR from `from` (its authority section an
  SOA of that serial, the only field servers read: Knot's `ixfr.c`) or, with no serial, an AXFR, and returns
  `Transfer::Full(Box<Loaded>)`, `Incremental(Vec<Changeset>)` (D207) or `UpToDate`. Timers, retries, NOTIFY and the
  zone's storage are the secondary's (step 13: it `apply`s each changeset to its zone before journaling it, as a
  changeset built from a transfer may not apply); XoT and IXFR over UDP are out. Time is `Io::now` and the
  wall clock of the TSIG `Io::unix_time` (the seam's, so the simulation owns both; a limit too far to add to the
  clock is none).
  - The stream (`transfer::stream::Reader`, sans-IO, a message in, the reader or the `Transfer` out; fuzz target
    `transfer_stream`, and `transfer_signed` for the verifier): each message decoded, of the query's ID, its TSIG
    verified when the query was signed (`dedens_tsig::ResponseVerifier`, D205, the last message signed; an error
    RCODE in a message with no TSIG after the first is a TSIG failure, as a forged one cannot be told from the
    primary's, no AXFR after it), a response of opcode QUERY, NOERROR, of the
    query's question (the first message repeats it, the next ones repeat it or leave it out, RFC 5936 §2.2.1), no
    answer record of invalid RDATA. The answer records go through a state machine: the zone's SOA first; an SOA
    second starts IXFR changesets (old SOA, removed, new SOA, added, RFC 1995 §4), each checked by
    `Changeset::new` and following the one before, the first from the client's serial, up to the opening SOA again,
    which is ahead of the client's serial (`NotNewer`) and which no `to_serial` before it passes
    (`BadMiddleSerial`, the RFC 1982 form of NSD's "bad middle serial", which `xfrd.c` compares as plain integers:
    a chain of steps under 2^31 may go round the serial space); the closing SOA is matched on its serial alone, as
    NSD does (`xfrd.c`; Knot ends an AXFR at any second SOA of the apex and an IXFR at a record equal to the
    opening one, `axfr_consume_rr` and `ixfr_next_state` in `refresh.c`; BIND not checked); a message of another ID
    ends the stream, though RFC 5936 §2.2.1 (note a) lets a client discard it: on a connection to the one primary,
    aborting is safe;
    anything else is the AXFR form, every record up to the opening SOA's serial again, an SOA of another serial
    inside refused. An IXFR answered by the opening SOA alone is up to date when its serial is the client's,
    refused (`NotNewer`) when behind it; a full zone not ahead of the client's serial is refused too (RFC 1982). A
    record after the closing SOA is refused, a stream closed before it is `Closed`: a truncated IXFR is `Closed`
    too, which `transfer` returns, no AXFR asked (Knot's `refresh.c` does not either; the secondary retries).
  - The zone of a full transfer is built by `Zone::from_records(apex, records, &Limits)` (amends D204: a load
    from records, not text, through the same `Builder`, each record's number its line): the checks of a load
    run, warnings are kept in the `Loaded`, an error refuses the transfer (secondary severity, step 13). A record
    of an owner outside the zone is dropped with a warning (`WarningKind::OutsideZone`, as Knot's
    `zone_contents_add_rr` does with a warning; the first `errors` of them are kept, the rest counted in one
    last warning) where a zone file, and a changeset at `Zone::apply`, refuse it.
    Records of a meta or question-only type or class (RFC 6895 §3.1-3.2: OPT, TSIG, TKEY, IXFR, AXFR, MAILA,
    MAILB, ANY, `RecordType::is_data`, `Class::is_data`) are refused by `Builder::add` whatever the source, the
    files, a transfer and the changesets `Zone::apply` takes.
  - The SOA over UDP (RFC 8945 §5.4, RFC 5452 §9.1): anyone can send a datagram of the query's ID, so one that
    does not come from an authenticated response is logged at debug and waited past, up to the deadline
    (`StreamError::spoofable`). Signed, that is every error before the TSIG verifies: no decode, no or a forged
    MAC, a key, a time off our clock; only a response that verifies ends the query, with its refusal (an RCODE,
    no AA, no SOA) or a TSIG error it signed (BADTIME from the primary's clock). Unsigned, a datagram that does not
    decode or whose question is not the query's is discarded; any other is taken, as a forged SOA would be. The
    verifier is cloned for each datagram, as one that verifies advances. At the deadline the last datagram waited
    past is the cause (`TransferError::Unanswered`), `Limit::Time` when none came: a response refused for our own
    clock is not a silent timeout. Over TCP a response refused ends the query.
  - Fallback: an IXFR refused for what the primary sent (an error RCODE, NOTIMP included, no answer, a wrong
    question, a malformed sequence, changes from another serial) is asked again as an AXFR, once, in the same
    time budget, as Knot (`try_refresh` in `src/knot/events/handlers/refresh.c`, once, on all but I/O failures)
    and BIND (`xfrin_recv_done` in `lib/dns/xfrin.c`, on an error RCODE or a bad header) do; NSD falls back on
    NOTIMP and FORMERR (`xfrd_xfr_check_packet` in `nsd/xfrd.c`). Not after a TSIG failure, a limit, a serial
    not ahead or a zone that does not load (`StreamError::retry_axfr`): an AXFR meets them again. Queries carry
    no EDNS (a transfer is over TCP; the SOA fits in 512 bytes) and no RD.
  - Limits (`transfer::Limits`, a test each): `time` 120 min for the whole transfer, the AXFR after an IXFR
    included, BIND's `max-transfer-time-in` (`bin/include/defaultconfig.h`), Knot and NSD having none; `idle`
    120 s for the connection or the next message, NSD's `tcp-timeout` (`configure.ac`), between Knot's 5 s and
    BIND's `max-transfer-idle-in` 60 min; `messages` 2^24 and `records` 2^24, as many as a zone may hold
    (`dedens_zone::Limits::records`; BIND's `max-records` is unlimited); `bytes` 1 GiB (Knot's `zone-max-size`
    and NSD's `size-limit-xfr` unlimited by default); `zone`, the zone's own (D204: 100 records per `RRset` and
    100 `RRset`s per name, BIND's `max-records-per-type` and `max-types-per-name`).
  - Test data (D203): the AXFR captures of the root and of zonetransfer.me replayed by a primary on the loopback
    address equal their zones' text; Knot's IXFR from the root's first serial applied to its older zone gives the
    newer; the IXFR captures up to date, AXFR-form and of one changeset; the signed ones, their TSIG stripped and
    made again by `dedens-tsig` for the test's query and clock, and the captured signed stream verified as Knot
    signed it; Knot's refusals (an unsigned request NOTAUTH without TSIG, a bad key, secret or time); faults made
    from the captures (a stream cut within a message, the closing SOA missing, a wrong ID, the last message
    unsigned, a serial going back, changes that go round the serial space), each a typed error; a signed IXFR of
    changes verified and applied; a TSIG failure mid-stream not asked again as an AXFR; the query IDs random; over
    UDP, a datagram of another ID, one that does not decode, a wrong question, a forged MAC, then the real
    response, signed and not, and the deadline's cause. The fuzz seeds are the transfers of
    `testdata/authoritative/recordings/` but the unsigned root's, too large to vary.
  - Memory: a transfer holds its records, names decompressed, until the zone is built. Measured on the root's
    AXFR (1.3 MB of wire, about 22 000 records, an unoptimised build, `/usr/bin/time -l` on the test, the recording
    and the replaying primary included): the peak of the test process goes from 16 MB to 40 MB, about 1 KB a
    record. The default `records` of 2^24 would then peak at some 16 GB, so a secondary sets the limits of its
    zones (step 13; TODECIDE: defaults).
  - Rejected: `Transfer::Full(Zone)` (the plan's: the warnings of the load would be lost); building the zone as
    the records come (the `Builder` is the crate's; the records are held once, the zone built at the end); a
    fallback after a TSIG failure or a limit (Knot does it on all but I/O; an AXFR is then refused the same and
    costs a second connection); the SOA query over TCP after a UDP timeout (the secondary's retry does it).

- D211 (amends D41, D122, D205, D208; amended by D214, D216, D217) Signed requests and zone access lists: `dedensd` verifies the TSIG of a
  request (RFC 8945, D205's `dedens-tsig`), signs its reply, and says per zone who may transfer it, notify the
  server of it or update it, by network and key. Steps 12 to 15 ask the lists; this step answers nothing new.
  - Keys: top-level `keys:`, a list of `{name, algorithm, secret_file}`, the algorithm one of D205's (any case), the
    file the secret alone in base64, as `kdig -y` takes it and the `secret` `keymgr -t` and `tsig-keygen` print. A
    file others can access is refused, its group warned of (D115's `guard_key`); it is read into a buffer of
    `MAX_SECRET_FILE` 1024 bytes wiped on drop (a secret of 765 bytes, past SHA-512's 128-byte block; `keymgr -t`
    makes 20 to 64), a secret shorter than the hash's output warned of (RFC 8945 §8, as `keymgr_generate_tsig`
    does). At most `MAX_KEYS` 1000 (D115; Knot, NSD and BIND bound none); a name twice, whatever its case, is
    refused (§10: one algorithm a name). `keys` without an authoritative stage first is refused: only the zones'
    replies are signed (below). Files, not secrets in the configuration as Knot, NSD and BIND have them: the
    configuration is read again as the user and at each reload, and may be readable by more than root.
  - Read once (amends D122): at start, as root, before the drop; the read as the user after the drop and every
    reload keep the keys of the running pipeline (`Pipeline::keys`) that `keys` still names, with the name, the
    algorithm, the secret file and the file's `Stamp` (D120: device and inode, length, mtime, ctime, taken from the
    handle at the read as root; the `Store` remembers them), so a key may be root's 0600 alone. The reload `stat`s
    the file, which needs no access to it, only to its directory: a rewrite in place, the way a key is rotated
    after a compromise, changes the stamp, and a file that cannot be `stat` (gone, or its directory closed to the
    user) cannot be told unchanged, so the key is revoked, the fail-safe, with a warning. A key `keys` no longer
    names or whose file changed is revoked by the reload (a warning for each): it verifies nothing, signs nothing,
    and a line naming it is an error. A key it adds or changes is not read (a warning: it takes a restart), and a
    line naming it is an error too, "not read" where the key is listed and "not in `keys`" where it is not, which
    fails the reload (D55). A reload that leaves the authoritative stage drops every key; `keys` is refused in a
    file without the stage, not for the keys kept. A `chmod` or `chown` of the file changes its ctime too: restart.
    The directory of a secret file must stay searchable by the user the server runs as.
  - Verification (`Pipeline::with_keys`, amends D41): `dedensd` sets it, its keys or none, whenever an
    authoritative stage opens the pipeline. After the read, the QR check, cookies and the rate limit (D113: a
    flood of signed requests is limited before it costs an HMAC; a slip stays unsigned: a client that signed
    discards it (§5.4) and waits out its timeout, no retry over TCP, a price the limit is worth), before D41's checks,
    whatever the opcode: the FORMERR, NOTIMP (NOTIFY and UPDATE until steps 15 and 14), BADVERS and AXFR and
    IXFR REFUSED (outside a zone's apex, D214) of a verified request are signed. Its failures are D205's, by RFC 8945 §5.3.2:
    FORMERR unsigned; NOTAUTH with BADKEY or BADSIG, unsigned; BADTIME and BADTRUNC signed. NSD does the same, the
    TSIG of every request before the opcode (`process_tsig`, `query_process`, `query.c`); Knot verifies only a
    request an ACL rule with a key matched (`process_query_verify`, `process_query.c`), so a signed QUERY gets an
    unsigned answer, which §5.3's MUST and a client's verifier refuse. An unsigned query costs no clock read and
    no walk of the message: the read (`Query::has_tsig`) says whether it holds a TSIG (docs/benchmarks.md: within
    noise, nothing measured moved). Without `with_keys` (a forwarder) a TSIG is a record like any other, as
    before: §5.5's forwarding of TSIGs is not done.
  - Signed replies: every reply to a verified request is signed with its key, at the time it was verified, over
    the request's MAC (§5.3). `Client::with_key` keeps the record's room (`Key::record_len`) out of what a reply
    fills, so a UDP reply truncates by D10 and D206 (TC, the question kept) and the signed reply fits the client's
    size; one that still does not is dropped, which only an error of a request with a 255-byte key name can be.
    Padding (RFC 7830) is sized before the TSIG is added, so a signed reply over DoT, DoH or DoQ is not a multiple
    of RFC 8467's block: the padding sits inside what the MAC covers, and a signed peer is an operator's, not a
    client whose queries an observer would classify by length.
    The TSIG is written in place after the reply (D214; this step copied the reply into a vector). Streams of
    signed messages (AXFR, IXFR) are D214's.
  - Past the zones: a signed request the zones pass on is REFUSED with EDE 20 (Not Authoritative, RFC 8914
    §4.21), signed: a cache, forward or recurse stage answers from upstream, later, outside `Pipeline::query`,
    and a stage's reply is not the zones' to sign (docs/TODECIDE.md, "Signed queries past the zones"). It is not
    forwarded: RFC 8945 §5.5's MUST for a forwarder (pass the TSIG on and verify the reply) is deliberately not met
    until a user signs queries to a server that also resolves; an unknown key is BADKEY there as anywhere.
  - Zone access lists (amends D208): each zone has `transfer` (AXFR and IXFR), `notify` and `update`, each a list
    of `{networks, key}`, empty unless written: nothing is permitted by default (RFC 5936 §5: SHOULD NOT be open
    by default; NSD's `provide-xfr` and Knot's `acl` none either). A line permits a request from one of its
    networks (D91's `Network`: no bits past the length, an IPv4-mapped address compared as IPv4) signed with its
    key, name and algorithm, or unsigned when it has none: a line without a key permits no signed request, as
    Knot's `check_addr_key` (`src/knot/updates/acl.c`) and NSD's `acl_key_matches` (`nsd/options.c`). Open to all is
    written `networks: ["0.0.0.0/0", "::/0"]`. A line has at least one network (Knot takes none as any: here it
    is written), a key one of `keys`; a list holds at most `MAX_LIST_NETWORKS` 1000 networks (D115; Knot, NSD and
    BIND bound none). `ZoneAccess::permits(action, address, key)`, found with the zone by
    `Authoritative::access`; `key` is a `VerifiedKey`, which only `Pipeline::verified_key` makes, with the
    pipeline's own keyring and clock (`pipeline/signed.rs`), so no caller asks the lists with a key it found by the
    name a request claims, or verified at another time or against another keyring. The step's planned `transport`
    parameter is dropped: no line says one (Knot's `protocol`, with XoT, RFC 9103 §9.4).
  - Refusal: steps 12 to 15 answer a request the list refuses REFUSED with EDE 18 (Prohibited), signed when the
    request is, as NSD's `answer_axfr_ixfr` (`axfr.c`) and RFC 2136 §3.3 for UPDATE. Knot answers NOTAUTH with no
    TSIG (D203's `axfr-unsigned-refused`, `update-signed-key-not-allowed`): NOTAUTH is RFC 5936 §2.2.1's code for
    a server not authoritative for the zone, and TSIG's for a failed check (§5.2), neither of which this is.
  - Tests: `dedens-server`'s `tests/tsig.rs` takes Knot's signed AXFR, IXFR and UPDATE requests (D203) through a
    pipeline with an authoritative stage and verifies the signed replies with D205's client verifier; the bad
    secret, unknown key, bad time captures and a MAC cut to 16 bytes answered BADSIG, BADKEY, BADTIME and BADTRUNC;
    a signed reply within 512 bytes; the replies' MACs of BADTIME and BADTRUNC; a TSIG not last or twice; another
    algorithm or case for a key's name; a COOKIE with Padding; a signed NOTIFY; an unsigned query; a signed query
    past the zones. `tests/zone_access.rs` the lines by network and key, and what makes a `VerifiedKey`.
    `dedensd`'s `tests/authoritative.rs` a signed query over UDP and TCP to the binary, the config's tests the
    keys, the lists and their bounds, the keys kept at reload (`the_keys_read_at_start_are_kept`: a file gone
    revokes), those a reload revokes, by name, algorithm, path or a file rewritten in place
    (`a_reload_revokes_the_keys_it_drops`), and a reload to a forwarder
    (`a_reload_may_drop_the_authoritative_stage_and_the_keys`). `kdig -y` accepts the signed answers (the
    commit's message).
  - Rejected: verifying only where a rule asks (Knot, above); reading the keys at every reload (the user would
    have to read the secrets); deny lines (Knot's `deny`, NSD's `BLOCKED`), until a user needs one: the lists
    permit, nothing else does.
- D214 (amends D41, D204, D205, D208, D211; amended by D216, D232) Transfers out: the authoritative stage answers AXFR (RFC 5936) and
  IXFR (RFC 1995) to the clients a zone's `transfer` list permits (D211), as a stream `dedensd`'s TCP and TLS
  connections drain one message at a time (`dedens_server::transfer`, `serve/transfer.rs`, `serve/tcp.rs`).
  - Which zone (amends D208): the question's name must be a zone's apex and its class the zone's; AXFR and IXFR are
    no longer REFUSED by D41's checks but answered by `Authoritative::transfer`. A name no zone has as apex is
    NOTAUTH when the pipeline has zones (RFC 5936 §2.2.1; Knot's `NS_NEED_ZONE` in `axfr_process_query` and
    `ixfr_process_query`, NSD's `answer_axfr_ixfr` in `axfr.c`), REFUSED without (D41). A client the list does
    not permit: REFUSED, EDE 18, signed when the request is (D211). An AXFR over UDP (RFC 5936 §4.2: TCP only;
    BIND's `xfrout.c` FORMERR, Knot's `axfr_process_query` NOTIMP), and either over QUIC, HTTPS, ODoH, CoAP or
    DNSCrypt over TCP (a sealed reply holds one packet, `Codec::STREAMS`): REFUSED, EDE 21 Not Supported (RFC 9103
    §7.8's answer to traffic a server will not take there). A zone without a version (D215) is a zone for this: after
    the list and the transport, SERVFAIL with EDE 24 (Knot's order, `NS_NEED_ZONE`, `NS_NEED_AUTH`,
    `NS_NEED_ZONE_CONTENTS`), as D215 says.
  - IXFR (RFC 1995): the client's serial from the SOA in the authority section (FORMERR without one, or one
    not owned by the question's name, §3; Knot's `ixfr_query_check`). Not behind the zone's (§2; a serial RFC 1982
    cannot order with it, 2^31 apart, counts as behind, as Knot's and NSD's compare), or over UDP whatever the serial: the SOA alone, which tells the client to ask over TCP
    (§4; Knot's `ixfr_process_query`, BIND's `xfrout.c` always, not only when the changes would not fit as §4
    allows). Behind: the changes since its serial condensed into one difference sequence (§6, D207's
    `Changeset::condense`) when the zone's `History` has them, else the zone whole in AXFR form (§4). The
    transfer holds the changesets shared (`Arc`) and condenses them in its first message, after the connection
    took its turn (below): a client past its quota, or a flood of IXFRs, copies none of the history.
  - History (amends D204): `dedensd` diffs each zone a reload changes against the version it replaces (D207's
    `Zone::diff`) and keeps the changesets in memory, `History::DEPTH` 20 deep (Knot's `journal-max-depth`) and
    never more records than the zone (BIND's `max-ixfr-ratio` 100%: past it the zone is the shorter answer). A
    reload whose difference is not a changeset (serial not ahead, D207) starts the history again, with a warning
    when the records changed and the serial did not (secondaries would keep the old zone); one whose zone is equal
    to the version it replaces (a file touched, a comment) keeps it. A zone replaced without a changeset (a
    secondary zone) falls back to AXFR until it records one; an UPDATE records its own (D216). A secondary zone
    records none: D215 swaps in each
    version by a rebuild, and nothing feeds `History` from the changesets of its IXFR, so a client's IXFR of a
    secondary zone gets it whole (an AXFR works as for any served zone; docs/TODECIDE.md, "The IXFR history of
    secondary zones"). A restart loses the
    history, but for a primary whose zone was updated: its load seeds it from its journal (D216). Another zone's
    IXFR then gets the zone whole (docs/TODECIDE.md, "The history of a zone across restarts"). `Zone::transfer_records` walks a zone from any
    `At` for the stream to resume, the apex SOA aside and its signatures within; occluded names and glue are
    transferred (RFC 5936 §3.5: MUST).
  - Messages (RFC 5936 §2.2.1): each made by `Transfer::next` when the connection has room for it, from the
    version of the zone (an `Arc<Zone>`) taken when the transfer began, so a reload swaps the zone under no
    transfer. The ID, opcode and RD of the request; QR and AA; RA, TC, AD and CD clear; the question in the first
    message only; our OPT in every message when the request had one (RFC 9103 §6.3.4), its cookie with it (D113).
    Filled to `MESSAGE_LEN` 16383 bytes, the last offset a compression pointer reaches (NSD's
    `AXFR_MAX_MESSAGE_LEN` in `query_axfr`, Knot's `KNOT_WIRE_PTR_MAX` in `axfr_process_query`), names compressed
    within each (§3.4); a record longer alone gets a message of up to 65535 bytes, one that does not fit there cuts
    the transfer (NSD's `query_axfr` ends it too). The records are gathered by their least length and encoded with
    `Message::encode_truncated`, which keeps those that fit; the rest start the next message. The root zone: 86
    messages, each over 90% full.
  - Signed (amends D205, D211): each message of a signed request signed in turn over the MAC before it (RFC 8945
    §5.3.1, D205's `ResponseSigner`, owned by the transfer: `into_owned`), at the pipeline's clock when the message
    is made. The key is looked up in the running pipeline's keyring by name and algorithm for every message: a
    reload that revokes it (D211) cuts the transfer at the next one, and a key the keyring still names is the
    key verified (D211: a changed key is not read until a restart). The TSIG is written in place after the message
    (`sign_in`, also for every signed reply, D211's copy gone): one allocation less a signed reply, and no 16 KB
    copy a message (docs/benchmarks.md).
  - Access (D211): the zone's `transfer` list is asked again at each message, of the running pipeline, for the
    request's address and key (verified or none), as the key is: a reload that removes the grant, the key or the
    zone cuts the transfer at the next message, not at its end up to 120 minutes later. A list that no longer
    names the client is as the zone's removal: the transfer is not refused, it stops.
  - The stream (`dedensd`): a connection that starts a transfer reads no more requests until it ends, as Knot's
    and NSD's; replies of requests in flight before may come between its messages (RFC 9103 §6.3.2: MAY
    intermingle). A message is made when no more than `TCP_QUEUED` bytes (D47) wait for the writer: a client that
    reads slowly holds one queue's worth and the zone's version, and one that stops is closed by the write timeout
    (D47's `TCP_WRITE`). Bounds (RFC 9103 §6.3.3: MAY limit, SHOULD SERVFAIL): `TRANSFERS` 10 at once and
    `TRANSFERS_PER_CLIENT` 2 per client (BIND's `transfers-out`, `transfers-per-ns`), past which SERVFAIL, signed
    when the request is. A client is an IPv4 address or an IPv6 /64, an IPv4-mapped address (`::ffff:a.b.c.d`)
    counting as the IPv4 one: a host owns its /64 (RFC 4291 §2.5.4), and would else take a quota for each address
    it has, so two secondaries sharing a provider's /64 share its 2 transfers; `TRANSFER_TIME` 120 minutes (BIND's `max-transfer-time-out`), past which the connection
    closes. Knot and NSD bound transfers by their TCP clients only (`tcp-max-clients`, `tcp-count`). There is no
    bound per connection: a connection runs one transfer at a time (above), so its bound is one, and `TRANSFERS` and
    `TRANSFERS_PER_CLIENT` bound the connections. A transfer's peak memory, over the zone (shared) and the buffer,
    is one message's records: 82 KB unsigned and 89 KB signed for the root zone (`axfr_root`, docs/benchmarks.md).
    `dedensd_authoritative_transfers_total{type=axfr|ixfr, outcome=done|limited|refused|cut}`: `limited` is
    SERVFAIL past a bound, `refused` the list's EDE 18 and the transports' EDE 21, `cut` a transfer that stopped
    (key or grant gone, `TRANSFER_TIME`, the client gone).
  - XoT: over DoT, as over TCP. RFC 9103 §7.2's TLS 1.3 only is not enforced: the DoT listener takes TLS 1.2 too
    (D66) and compio-tls's stream does not say which version was agreed (docs/TODECIDE.md, "XoT over TLS 1.2").
  - Tests: `dedens-zone`'s `tests/transfer.rs` the walk (the zone again from it, occluded names, any resume point);
    `dedens-server`'s `tests/transfer.rs` every test zone and the root capture read back by D210's stream reader,
    signed and unsigned, IXFR condensed, up to date, past the history, over UDP, refusals, the revoked key, the
    message bounds, a zone without a version; `dedensd`'s `tests/transfer.rs` AXFR and IXFR across a reload, a denied client, a client that
    does not read and the quotas, `tests/secondary.rs` a secondary zone transferred out by AXFR and one expired answered SERVFAIL; `serve/tcp.rs` the time (D232). `just transfer-interop` has Knot 3.6.2 transfer every test zone from `dedensd` by
    AXFR, ISI.EDU. and the root by IXFR after a reload, unsigned then signed (outside the gate: it needs D203's
    image). A fuzz arm drains every transfer `serve_query` starts. `axfr_root` (docs/benchmarks.md): 1.2 ms the root
    unsigned, 1.6 ms signed.
  - Rejected: several transfers interleaved on one connection (§6.3.2's MAY; Knot and NSD send one at a time
    too): a client opens connections; the changesets kept in D207's journal file, which outlives a restart: the
    files of the state directory are steps 13's and 14's, which write them; NOTAUTH for a denied
    client (Knot, D211). Not in this step: XoQ (RFC 9250 §5.7) and the padding of transfers (RFC 9103 §7.9.1,
    §7.10.3: no policy defined).
- D215 (amends D122, D208, D210; amended by D216, D217, D231) Secondary zones (`apps/dedensd/src/secondary/`, the authoritative phase): a zone
  of the `authoritative` stage is transferred from its primaries, kept up to date by the timers of its SOA (RFC 1034
  §4.3.5) and across restarts in `state_dir`, served as a zone file is (D208).
  - Configuration: a zone gives `secondary: { primaries: [{address, key}] }` instead of `file`, one of the two
    (`file` becomes optional; the settings keep two `Option`s, `file` and `secondary`, one of them checked when the
    stage is built: an `untagged` or flattened enum would answer "did not match any variant" for a typo in either,
    and `flatten` voids `deny_unknown_fields`). `address` an IP address, port 53 unless given, neither port 0 nor
    the unspecified address; `key` a name of `keys:` (D211), the queries signed with it; at most `MAX_PRIMARIES`, 16 (D115: each costs up to the SOA query's 10 s when a refresh
    fails; Knot, NSD and BIND bound none). A secondary apex is in one stage. Primaries are asked in order, the first
    that answers decides; transfers are over TCP only (no XoT, the phase's choice). The zone's access lists apply as
    to a zone file's. A secondary zone with a non-empty `update:` is a configuration error: UPDATE is refused for a
    zone whose text its primary owns (RFC 2136 §3.1.1 has a slave forward it to the primary, §6, which no step does).
  - One thread, `dedensd-secondaries`, owns every secondary zone: files, timers and transfers, on a compio runtime,
    its task generic over `Io` so that the simulator drives its clock (D182). The thread reloading sends it the zones
    after each configuration built, when it differs from the last told, as each transfer rebuilds one
    (`Secondaries::configure`; `Key` compares by name, algorithm and secret, in constant time; a zone kept keeps
    its version and timers, a new one is read from disk (but for the start configuration's, read before it, see Persistence), a zone gone is dropped with its refresh, aborted, which
    frees its slot, its files left and logged: none is deleted, the directory being shared, see below); it sends
    back each new version, or the end of one (`Wake::Zone`), which the thread reloading holds in `zones::Held` and serves by building the pipeline again from
    the last text read, as a rollover does (D200): a version costs a rebuild, a query nothing. `Secondaries::refresh`
    makes a zone due now: NOTIFY's entry point (step 15), whose NOTIFY during a refresh marks the zone due again at
    its end, or the change it announces waits for the next refresh (NSD keeps the notified serial while a transfer
    runs, `soa_notified`, `xfrd.c`). At most `IN_FLIGHT`, 8, refreshes at once (a refresh holds
    a connection and an AXFR its zone; Knot runs them on `background-workers`, as many as CPUs, NSD up to
    `xfrd-tcp-max` 128, `options.c`, BIND `transfers-in` 10); the zones due start the oldest `next` first, so that
    the retries overdue at a start go before the new zones. The work on files is synchronous on this thread, no
    refresh going on meanwhile: a new zone's text read, parsed and its journal replayed in `configure` or, at the
    start, `Restored::read` (the root's takes about a second), the files written after each transfer in `refreshed_zone`; a transfer under way waits,
    its idle timeout (D210, 120 s) not met by a write of that size. Not moved to `spawn_blocking`: a refresh is
    rare per zone, and one thread owning the files needs no lock.
  - A refresh queries each primary's SOA (D210's `soa`). Ahead of ours (RFC 1982): a transfer from our serial (IXFR,
    D210's fallback to AXFR), or an AXFR without a version; equal: up to date, refresh and expire renewed; behind:
    not followed, logged, the expire running on, as Knot (`soa_query_consume` and `finalize_timers_noexpire`,
    `src/knot/events/handlers/refresh.c`) and NSD (`xfrd.c`, `compare_serial` under 0 ignored); 2^31 away (RFC 1982
    §3.2: undefined) also not followed, where Knot (`serial_is_current`) and NSD (`compare_serial` over 0) take it as
    ahead and transfer, which D210 then refuses as going round the serial space; no primary answering or a transfer
    failing: the retry. A transfer is checked as a load (D204): warnings logged, an error, or an IXFR that does not
    `apply` to our version, refuses it and keeps the version, and the next primary is not tried: the first that
    answered decides, as for a version behind. Next refresh at refresh (after an answer) or retry (after a failure)
    from the SOA, each clamped (`secondary/timers.rs`, D115): refresh 2 s (Knot `refresh-min-interval`, `schema.c`)
    to 28 days (NSD `max-refresh-time`, `options.c`), retry 1 s (Knot) to 14 days (NSD), expire at least 3 s (Knot);
    jittered down to 90 %, when over 10 s, as NSD's `xfrd_set_timer` (`xfrd.c`), so that zones loaded together do not
    query together, never later, and never the expire. Neither is set past the version's expire (NSD's
    `xfrd_set_timer_refresh` and `xfrd_set_timer_retry`, "whichever is earlier"; an expire under the refresh is
    legal), where the zone expires and is due at once from its first try (Knot `zone_perform_expire`, `zone.c`:
    next refresh and expire now). A zone without a version is tried at 5 s × tries², at most
    2 h, plus a draw under 30 s, Knot's `zone_bootstrap_next` (`src/knot/zone/zone.c`).
  - Expire: a version past its expire is dropped, logged at error and counted; a zone without a version (never
    transferred, expired, or its files not read) is held by the stage (`Authoritative::with_unavailable`, with the
    zone's access lists) and its names answered SERVFAIL with EDE 24 Invalid Data (RFC 8914 §4.25), as Knot answers
    a zone without contents (`NS_NEED_ZONE_CONTENTS`, `src/knot/nameserver/internet.h`) and NSD one not loaded
    (`query.c`), not left to the next stage; the prewarm leaves such names alone (`Authoritative::holds`). It stays
    tried as above.
  - Requests for a zone without a version (closes the TODECIDE on its access lists): the stage routes them by the
    one holder of a name, `Authoritative::access`, which gives the zone or the unavailable apex with its lists
    (`Authority`). A transfer (AXFR, IXFR) of such a zone is answered SERVFAIL, as a query, after its `transfer`
    list, as Knot (`NS_NEED_ZONE`, `NS_NEED_AUTH`, then `NS_NEED_ZONE_CONTENTS`, `axfr.c`, `ixfr.c`): a client the
    list does not permit is refused (D211's EDE 18), not told the zone has no contents. The EDE is 24, not 14 (Not
    Ready), which Knot gives only a transfer held back (`axfr.c:144`, `ixfr.c:187`, a frozen zone); an UPDATE is
    refused as for every secondary (above). A NOTIFY goes through the zone's `notify` list and starts a refresh, not
    SERVFAIL: it is what brings a zone its first version (Knot's `notify.c` asks no contents). Transfers out are
    D214's, which follows these rules (`Authoritative::transfer`, an apex of the zones without a version after one with
    a version); the sending of NOTIFY is step 15's.
  - Persistence (`secondary/disk.rs`), `state_dir/zones/<zone>/`, `<zone>` the apex lowercased, bytes outside
    `[a-z0-9_-]` as `%xx`, labels joined by dots, trailing dot (`root` for the root, which no other name gives; a name over 255 bytes, which an
    apex of escaped bytes gives, is cut to 200 and ended by `~` and the first 16 bytes of its SHA-256 in hex, `~` being
    written by no label; the
    one layout, `secondary::zone_dir`, of every zone that keeps files, a directory holding either a secondary's
    files, known by `timers`, or an updated primary's: a zone may change from one to the other between runs, so the
    code that reads a directory checks whose it is):
    `zone`, the zone's text (SOA first, `Record`'s presentation), written whole after each full transfer and
    whenever the journal no longer reaches it, through a `.part` file, `fsync` and rename; `journal`, D207's, each
    IXFR's changesets appended once applied; `timers`, the last refresh and the expire's deadline, Unix seconds,
    written after each answer. Read when a zone is first configured: for the start configuration's zones, by
    `Restored::read`, which `main` calls once privileges are dropped (the files are the user's) and before the
    listeners start, so that the first pipeline serves the versions and a restarted secondary answers from its files
    on its first query, as Knot and NSD, which load a secondary's copy before serving; the thread takes the zones
    read, no file read twice, and a reload's new zone is read by it. An updated primary (D216) is restored when the
    configuration is built, so it was served from the first query already. The text loaded (no `$INCLUDE`), the journal
    replayed from its serial (one that does not apply is cleared, warned; a file that is not a journal or is over
    D207's size is removed and made again, warned, and one that cannot be emptied is left, the text and the timers
    kept all the same: the journal is derived data; one that cannot be opened is skipped, warned, and the text
    written whole after each IXFR), served until its expire, refreshed at its refresh; past its expire, or a file that does not read, the zone is transferred again. A `.part` file a
    killed write left is removed at that read, text or not. The directory is `0700` made or found (a new one synced
    into its parent), and `state_dir/zones` made for the user `dedensd` drops to (amends D122) whenever privileges
    are dropped, whatever the zones, so that a secondary added by a reload finds it (the one entry
    `secondary::dir`, which `privileges::prepare` shares with the downloads' directory: made when missing, left as
    is, whoever owns it, when it exists), and checked writable by it, an error at start, only if the start
    configuration has a secondary; else only made, a failure warned of. `state_dir` is made for the user before it (it is a
    directory of root files, D128), or `prepare` would make it as root, with the parents it makes, and the user
    could not write the root anchors' state there; the `state_dir` of the first configuration with a secondary is
    taken, a changed one after that takes a restart for them, warned once per directory.
  - Transfer limits (closes the TODECIDE of D210, amends D210): every secondary uses `transfer::Limits::default()`.
    The primaries are the operator's, trusted with one transfer's memory; `IN_FLIGHT` bounds how many at once. The
    product, `IN_FLIGHT` × what D210's bounds let one transfer hold (some 16 GB at 2^24 records), is some 128 GB,
    never reached by zones of the size of the root's or a TLD's: a user who runs larger ones sets per zone limits
    (TODECIDE, settings per secondary zone).
  - Metrics: `dedensd_authoritative_refreshes_total` by `result` (`full`, `incremental`, `uptodate`, `behind`,
    `refused`, `failed`), `dedensd_authoritative_expired_total`; the serial and zones gauges count secondaries
    (amends D208); `dedensd_authoritative_answers_total` kind `unavailable`.
  - Test data (D203): a primary on the loopback address replays Knot's captures: the root's AXFR, kept and served
    after a restart without the primary; Knot's IXFR from the root's previous serial applied to that zone on disk,
    journaled; a primary whose SOA is behind ours not followed; a zone on disk past its expire answered SERVFAIL,
    EDE 24; the first query of a restarted secondary, its primary out of reach, answered from the files. Unit tests: the clamps, jitter and bootstrap; refresh, retry and expire timing; the text written and read
    back equal for the root, zonetransfer.me and RFC 5155's zone; the directory names. An expire while serving waits
    for the simulator's clock (step 17).
  - Rejected: a task on serving thread 0, as prewarm (D96), whose disk writes and the root's 1 s load would stall
    queries; swapping the zone inside the stage (`ArcSwap`), which would change the stage steps 12 and 14 share and
    add a load per query; a thread per zone (10 000 zones); per-zone timer and limit settings (Knot's
    `refresh-min-interval` and friends), until a user asks; a binary snapshot of the zone (the text is D204's
    load, readable by an operator); dropping a version when a primary goes behind (Knot keeps it).
- D216 (amends D41, D122, D205, D208, D211, D214, D215; amended by D231) Dynamic UPDATE (RFC 2136, the authoritative phase): a zone whose
  `update` list (D211) permits the client takes its updates, made one at a time on the version held, saved in
  `state_dir` before the reply, then served.
  - Message (`dedens_proto::Update`): `Update::read` parses a decoded UPDATE into its zone, prerequisites (§2.4:
    `Exists`, `Equals`, `Absent`, `InUse`, `NotInUse`) and changes (§2.5: `Add`, `DeleteRrset`, `DeleteName`,
    `Delete`), an illegal form unrepresentable past it. The zone section holds one SOA question (§3.1.1, FORMERR);
    each record is checked by §3.2.5 and the prescan of §3.4.1.3 (FORMERR, NOTZONE for a name outside the zone),
    the whole message before any prerequisite is compared: §3.2 compares as it reads, Knot compares the
    prerequisites before it prescans the updates (`ddns_process_prereqs`, `ddns_precheck_update`,
    `src/knot/updates/ddns.c`), so a malformed update behind a prerequisite not met is FORMERR here, that
    prerequisite's code there. The `Equals` records of a name and type gather into one set (§3.2.4). A record of
    class ANY or NONE with no RDATA decodes (§2.4, §2.5: `Record::from_raw` and `Query::read` accepted none
    before) in a message of opcode UPDATE alone: in any other it is RDATA invalid for its type, as before, and a
    record read alone (`Record::from_wire`) is read as an UPDATE's. An EDNS version past 0 is
    BADVERS (RFC 6891 §6.1.3) whatever the opcode, before it is NOTIMP: an UPDATE with one is BADVERS with zones
    as without. Fuzz target `update_message`, seeded with the captured requests.
  - Zone (`Zone::update(&Update, &Limits) -> Result<Option<Updated>, Rejection>`, `dedens-zone`): the
    prerequisites against the version held (§3.2; a name is in use when it owns a record, an empty non-terminal
    is not), then each change in order on a copy of the names it touches (§3.4.2): an SOA added at the apex only,
    replacing the SOA when its serial is ahead (RFC 1982), deleted never; the apex's NS RRset never deleted whole,
    its last NS kept, a deletion of the apex name keeping SOA and NS (§3.4.2.3, §3.4.2.4); a CNAME onto other data
    and other data onto a CNAME ignored (§3.4.2.2, RFC 2181 §10.1), a DNAME being other data (RFC 6672 §5.2):
    a second DNAME is added beside the first, which the checks of the new version refuse (REFUSED), where Knot
    replaces it (`process_add_cname`, `src/knot/updates/ddns.c:375`), and data added under a DNAME is added, as a
    zone file would hold it, where Knot ignores it (`adding_to_cname`, `ddns.c:303`); a record already present
    gives its RRset the update's TTL (§3.4.2.2: "the Zone RR is replaced by Update RR"; RFC 2181 §5.2: one TTL
    to a set), where Knot ignores it, its TTL with it (`process_add_normal`, `ddns.c:440`), and changes an RRset's
    TTL only when it adds RDATA with another one (`solve_add_different_ttl`, `src/knot/updates/zone-update.c:433`). The names touched give a
    `Changeset` (D207) whose SOA is the one added, else the serial plus one (§3.6, choice 12), and `Zone::apply`
    (D231: `Zone::splice`, the touched names alone) builds and checks the new version: a check that fails is REFUSED (Knot's answer to its semantic checks). No
    change is `None`: NOERROR, no new version, the serial kept, as Knot (`update-delete-apex-ns`). RRSIG, NSEC,
    NSEC3 and NSEC3PARAM are refused (REFUSED; RFC 3007 §3.1.1; Knot refuses NSEC3PARAM, `check_update`), and so
    is every change to a signed zone, one with an NSEC or NSEC3 chain or a signature (`Zone::is_signed`, which
    D224's cluster check uses too): zones are pre-signed (D209, choice 3) and an update would leave their
    signatures and chain stale. A DNSKEY without signatures
    (zonetransfer.me) is not signed.
  - Pipeline (amends D41, D211): UPDATE is no longer NOTIMP once an authoritative stage opens the pipeline
    (without one it is, as before). The request is read whole (`Message::decode`, `Update::read`), its zone
    found among the zones by its exact apex, else NOTAUTH (§3.1.1); the client is asked of the zone's `update`
    list, else REFUSED with EDE 18 (§3.3, D211). A line of that list names a key (a keyless line is refused at the
    configuration's load: an UPDATE is signed, RFC 3007 §3) and may limit what it permits, RFC 3007 §3.1's SHOULD,
    as Knot's ACL does (`update_match`, `src/knot/updates/acl.c`): `types`, the types of the records changed (a
    deletion of a name is ANY), each of the update's changes in the list, none listed none limited
    (`update-type`); `owner` `key` (the key's name), `zone` (the apex) or `name` with `owner_names` (absolute, or
    relative to the apex, as Knot appends the zone), each change's owner standing to it as `owner_match` says,
    `sub-or-equal` by default, `equal`, `sub` or `pattern` (a `*` label for any one label, the other labels and
    their count the name's: Knot's `match_pattern`) (`update-owner`, `update-owner-match`, `update-owner-name`).
    The lines are tried in order, the first whose client and limits hold permits; one that holds for the client
    only does not refuse the update to a line below it (Knot's `acl_allowed` goes on to the next ACL when
    `update_match` fails). It leaves as `Step::Update(Box<Updating>)`: the request's bytes
    and what its reply needs, owned, and the zone (`Arc<Zone>`) the stage serves. `Pipeline::updated(&Updating, rcode, ede, out)` writes the reply once the
    update is made: the request read and its TSIG verified again, at the time it was verified at first, so that an
    update that waited past its fudge is not BADTIME, the header and the zone section copied, the other sections
    empty (§3.8), signed as the request (D211), at the time of the reply. The replies
    are Knot's to the byte on the 20 captured requests that reach it. A secondary's zone (D215) takes no `update`
    list (the configuration refuses one, before it reads the lists), and an apex held as a secondary that has no
    version yet (`Authority::Unavailable`) is refused as well: REFUSED with EDE 18, nothing is forwarded (§6).
    Tested in `dedens-server`'s `tests/update.rs` and in `config::authoritative`'s.
  - `dedensd` (amends D208): the serving thread hands the update to the thread reloading, which holds the zones
    (`Held`, D55's `Store`), through `Current`'s `Updates`, and waits for its RCODE in an upstream query's place.
    That thread makes the updates as they come, those queued behind one taken with it, one at a time on the
    version held (§3.7; Knot's event handler takes its queue whole, `src/knot/events/handlers/update.c`), saves
    each new version (§3.5), builds the pipeline again from the text it last read (D55's reload, no file read, and
    the zones held as they are: no file is looked at, so a file edited without a SIGHUP is not read, nor an
    update just answered dropped by its serial) so the next query is answered from it, then answers. The update
    is made on the zone the request's pipeline serves, found by the zone's lineage, not by its apex: the zone held
    keeps a `Weak` of every version it handed a reading (`Held::zone`), which an update's `Arc` is matched against,
    and the update is made on the last version, whichever the pipeline that admitted it serves (a second update
    waiting for the thread is of the pipeline of the version before the first's). The versions nothing holds are
    dropped at the end of a reading. A zone read from another file, or two stages with one apex, make no
    ambiguity; a zone no longer served is NOTAUTH. At most `MAX_PENDING_PER_ZONE` 8
    wait for a zone, and `MAX_PENDING` 100 together (Knot's queue of a zone is 8, but only while its updates are
    frozen, `update_enqueue`, `src/knot/nameserver/update.c`; BIND's `update-quota` is 100,
    `bin/include/defaultconfig.h`): past either, REFUSED with EDE 14 (Not Ready), so a zone whose client floods its updates does not take the
    others' places. An update waits while the thread
    downloads lists, 30 s at most (`UPDATE_WAIT`): past it the client has SERVFAIL, the update made or not, which
    its prerequisites, or the SOA serial, tell. Each update costs the thread a copy of the zone, then its text
    written, synced and renamed: for a zone of 100 000 records some 50 ms to make the version (`update_dedens`), and
    some 70-100 ms from the request to the reply, which covers the save and the reload that serves the version, so
    20-50 ms is an upper estimate of the save (`docs/benchmarks.md`, `update_dedensd`), growing with the zone, so a zone takes some 10 updates a second whatever the client's rate, and the 8 that
    wait for it are some 0.8 s. A reload that fails after the save answers NOERROR all the same: the version is
    saved, and served from the next reload. Metric `dedensd_authoritative_updates_total` by result (`changed`,
    `unchanged`, `prerequisite` for one not met, which clients that use them send as a matter of course,
    `refused` for the changes the zone cannot take, `failed`).
  - Storage (amends D122, D215): the zone's directory of `state_dir/zones/`, the secondaries' (D215,
    `secondary::zone_dir`: the apex's labels in lower case, `%xx` for a byte outside `[a-z0-9_-]`, the root `root`,
    a name over 255 bytes cut and ended by `~` and a SHA-256 digest: the name of a directory is one file name, so
    a long apex of escaped bytes can be kept), the one layout for every zone that keeps files, written by the one
    writer (`secondary::disk::write_zone`, the SOA first): `zone`, the version whole as text, replaced (written,
    synced, renamed) at each update, then `journal`, D207's, the changeset appended for IXFR (step 12), bounded
    by `JournalLimits`' default (100 MiB, 20 changesets); a
    journal whose tip is not the changeset's start, after a crash between the two writes, is cleared. A directory
    holds either a secondary's files, known by its `timers`, or a primary's: a zone that was a secondary and is
    a primary now has its zone file served, the copy of the directory neither served nor overwritten (an update
    there is SERVFAIL, logged), the one check being the `timers` file; a load removes the `.part` files a killed
    update left in the directory (D104). The directory is prepared by D122's `dirs`, as the secondaries' is, for
    every configuration: the user must be able to write it, and the start fails if not, when the start configuration
    has a zone that keeps files, a secondary or a primary whose `update` list is not empty (an update that cannot be saved is SERVFAIL, and a
    zone that takes updates over a directory that cannot be written is one that cannot work); the directory is
    made whatever the configuration, so that a zone a reload adds finds it, and if the user cannot write it then,
    D128's warning is all, as for the files of the other stages. The `zone`
    written is the commit point: a restart serves it, so an update whose `zone` is not written is SERVFAIL
    (§3.4.2.1), the version held unchanged, and one whose `zone` is written is NOERROR whatever the journal does:
    a journal that fails is dropped and its file removed, logged, and IXFR of the versions before is AXFR (RFC
    1995 §4). At a load the saved zone serves, whether the zone's `update` list permits any now (a zone whose list
    was removed keeps its serial, which secondaries hold, RFC 1982; it takes no more: REFUSED), unless the zone
    file's serial is ahead of it: an operator's edit with a higher serial replaces the updates, warned of, and the
    `zone` and `journal` saved are removed, as they end at a version no longer served, at the end of the reading
    that loaded the file (one that fails leaves the versions of before served, and saved), unless an update saved
    anew first; the history and
    the journal held in memory are dropped with them (a journal handle left would append to a file removed). A file edited since the
    last save, its serial not ahead, is warned of too (its edit is ignored until the serial is raised). A record
    count per UPDATE has no bound but the message's 65 535 bytes (Knot, NSD and BIND none either); the zone's by `Limits`.
  - IXFR history (amends D214): an update is a version of the zone like a reload's, and its changeset the
    history's last (`Held::update`: `History::with`), so that an IXFR from the serial before it is answered with
    the update's changes, as one from the serial before a reload is (D214), and not the zone whole: the reading
    that follows an update finds the files unchanged and adds nothing. A load that restores a saved version
    seeds the history from the changesets of its journal (`Journal::changesets`), when the journal ends at that
    version, so that an IXFR from a version before a restart is answered with the changes too; the history in
    memory, when the process holds one, is what goes on. A journal that does not end at the saved version (a
    crash between the two writes) or cannot be read gives an empty history and is cleared by the next append.
  - Replay (amends D205): a signed request verifies within its fudge (300 s) of its Time Signed, so a copy
    captured on the path verifies for up to 600 s of the server's time, and a replayed UPDATE is made again,
    undoing what came after it (a delete replayed once the name was added back). The pipeline keeps, per key, the MAC of
    each signed UPDATE it admitted, until the request's Time Signed plus its fudge, at most `REPLAYS_PER_KEY`
    1024 (the oldest forgotten first), shared by the pipelines of a reload (`Pipeline::with_replays_of`), and
    what became of it: pending until `Pipeline::updated` gives the RCODE of the reply, then made. A copy of one
    pending is dropped, and the client's wait goes on; a copy of one made is answered the RCODE of the first and
    its extended error (REFUSED with EDE 14 when the queue was full), signed at the time of the copy, and not made again. The MAC covers the message ID (§4.3.2), so only the
    same bytes are a copy; and a client resends them: BIND's `nsupdate` sends the same bytes again, to the same
    server, after 3 s (`lib/dns/request.c`), so that an answer of BADTIME (§5.2.3's) would make a client whose
    reply was lost fail an update that was made. §5.2.3's SHOULD of a last Time Signed per key is not done: it
    refuses an earlier time only, and a UDP reordering of a client's own updates would be refused. Knot and NSD
    keep nothing (`src/libknot/tsig-op.c`, `tsig.c`). Only admitted UPDATE requests: a replayed query or transfer request reads and changes nothing.
    A server restart forgets them: a copy within the window is then admitted once more.
    The memory is `REPLAYS_PER_KEY` MACs of at most 64 bytes per key, the keys the configuration names.
  - Not yet: UPDATE of a signed zone (online signing); forwarding (§6); GSS-TSIG and
    SIG(0); an UPDATE from `dedens` (TODECIDE, D212).
  - Tests: `dedens-proto`'s `tests/update.rs` the captured requests (D203) as `Update`s (snapshot), each FORMERR
    and NOTZONE of §3.1.1, §3.2.5 and §3.4.1.3; `dedens-zone`'s `tests/update.rs` every captured UPDATE of
    `example.` against Knot's RCODE and Knot's zone after it (its AXFR, signatures stripped from both), the SOA,
    TTL, apex and signing rules; `dedens-server`'s `tests/update.rs` Knot's reply bytes, a signed reply verified,
    REFUSED with EDE 18, an update beyond its line's limits REFUSED, NOTAUTH, NOTIMP without zones, and the
    limits' matching (`zone_access.rs`); `dedensd`'s the limits read from the configuration, the bounds on waiting updates, the order with
    the other wakes, a load restoring the saved version unless the file is ahead, the history of an update and
    of the journal, a secondary's directory left alone, the leftovers swept, and `tests/authoritative.rs` a
    signed UPDATE over TCP to the binary served and kept across a restart, an IXFR from the serial before it
    answered with the update's changes before and after the restart, the unsigned one REFUSED. `just
    update-interop` (outside the gate) runs Knot's `knsupdate` and `kdig` against `dedensd`.
  - Rejected: a swappable zone in `Authoritative` the serving threads read under a lock (the thread reloading owns
    the zones already, and a reload swaps the whole pipeline lock-free for them); making the update on the serving
    thread (its writes and fsync would stall its queries); replaying the journal over the zone file at each load,
    as Knot's `zonefile-load: difference` (the saved zone is whole, the journal is for IXFR); a per-key last Time
    Signed (above); BADTIME, BADSIG or a plain REFUSED for a copy (BIND's `nsupdate` resends the same bytes, and
    reads BADTIME as clock trouble, a failed update, though it was made); a copy of one pending answered at once
    (the RCODE is not known yet, and a reply of another would be taken for the first's).
- D217 (amends D41, D208, D211, D215) NOTIFY (RFC 1996, the authoritative phase): the authoritative stage takes a
  NOTIFY its zone's `notify` list (D211) permits and the zone's secondary refreshes from the notifying primary at
  once; a primary, or a secondary, sends each new serial of a zone to the servers its `notify_to` lists, and to
  them alone (as Knot and NSD, not BIND's NS records).
  - In (amends D41, D211): with zones, a NOTIFY of EDNS version 0 goes to `Authoritative::notify`, not NOTIMP: no
    question FORMERR; a zone found by its exact apex and class (D214's lookup, a zone without a version included,
    the one way it gets its first, D215), else NOTAUTH (Knot's `NS_NEED_ZONE`, `process_query.c`; NSD answers
    NXDOMAIN); the zone's `notify` list next, REFUSED with EDE 18 (NSD, `answer_notify`, `query.c`, and D211's
    refusals; Knot NOTAUTH); a question type other than SOA FORMERR (Knot's `NS_NEED_QTYPE`, `notify.c`). The
    reply is NSD's (§4.7): the question, QR and AA, no records, NOERROR, signed when the request was (D211);
    `Step::Notify(len, Notified)` carries the zone and the client's address to the transport, which sends the
    reply and hands the `Notified` to `Current`'s `Notifies`. The SOA in the answer section is not read (§3.7: a
    hint, unsigned; Knot ignores a NOTIFY whose serial it holds, which costs a SOA query here, as NSD's does).
    Metric `dedensd_authoritative_notifies_total` by outcome (`accepted`, `refused`): `dedens-server` logs
    nothing, so the refusals §3.10 would log are counted. The NOTIFY is no hint of where the zone comes from
    beyond its address: the list, not the source, decides whom to trust (§5).
  - Refresh (amends D215): `Notifies` is a channel of `MAX_NOTIFIED`, 10 000 (one per zone of `MAX_ZONES`; Knot
    schedules the refresh in the query's thread, NSD passes it to `xfrd` by its IPC, neither bounds one), the
    excess dropped and logged at debug (the zone's timers refresh it all the same), read by the
    `dedensd-secondaries` thread beside its commands (`Command::Refresh` and `Secondaries::refresh` are gone). A
    NOTIFY of a zone it holds makes the zone due now (§3.11) and its next refresh asks first the primary whose
    address sent it (Knot's `zone_set_preferred_master`, NSD's `request_xfr` match), the others after in their
    order; one during a refresh makes the zone due again at its end (§4.4, NSD's `notify_serial`): `refreshed_zone`
    no longer loses it. A NOTIFY of a zone not secondary is answered and dropped.
  - Out (amends D208): a zone's `notify_to: [{address, key}]`, `MAX_NOTIFY_TARGETS` 16 (D115; NSD sends to 16
    at once, `NOTIFY_CONCURRENT_MAX`, `xfrd-notify.h`; none bounds the list), port 53 unless written, the key one
    of `keys:`. The configuration built gives each zone with targets and a version, `Peers::notifications`; the
    thread reloading holds a `Notifier` of the serial each zone was last sent at: the start sends every zone
    (§4.1, Knot notifies on load), a reload each whose serial changed (its file, an UPDATE D216, a transfer D215:
    each is a rebuild, §4.2), a zone dropped is forgotten. Thread `dedensd-notify` (`apps/dedensd/src/notify.rs`,
    generic over `Io`, D182), started with the first zone: `IN_FLIGHT` 8 zones at once, each to all its targets
    together, so 128 sockets at most (NSD's `XFRD_MAX_UDP_NOTIFY`, `xfrd.h`; Knot's `background-workers`; BIND's
    `notify-rate` 20 a second); a new serial of a zone under way aborts it and starts anew (§4.4, NSD's
    `notify_disable`), one waiting is replaced. `dedens_net::notify::notify` (§4.5): a new random ID, opcode
    NOTIFY, AA, the SOA question and the zone's SOA in the answer (§3.7, as Knot and NSD), signed with the target's
    key; over UDP (§3.4), the same message sent `Retries::sends` 5 times, `wait` 3 s apart (NSD's
    `XFRD_NOTIFY_RETRY_TIMOUT` and `notify-retry`, `options.c`; §3.6 says 60 s; BIND 5 s, twice, then TCP), an
    answer matched by ID, QR, opcode, its question and, with a key, its TSIG (`answer`; anything else waited past,
    §3.6), NOERROR acknowledged, NOTIMP the end (§3.12), another RCODE sent again (NSD), none in 15 s given up.
    Metric `dedensd_authoritative_notifications_total` by outcome (`acknowledged`, `notimp`, `unanswered`,
    `failed`); logs per target at debug, info for NOTIMP and the unanswered, warn for a request not sent.
  - Not yet: NOTIFY over TCP (Knot sends over TCP; RFC 1996 §3.4 allows it); the zone's NS records as targets
    (BIND's default, out of the phase); `also-notify`-like options per server; catalog zones (step 16).
  - Tests: `dedens-server`'s `tests/notify.rs` Knot's captured NOTIFY requests answered as NSD answered them
    (header and question; NOTAUTH where NSD says NXDOMAIN), a zone without a version notified, REFUSED with EDE
    18, FORMERR and NOTAUTH, a signed NOTIFY answered signed (`tests/tsig.rs` one refused signed), the metric;
    `dedens-net`'s `tests/notify.rs` the request against Knot's captured one, NSD's captured reply acknowledging,
    the sends again, run out, NOTIMP, answers to another request or from another question waited past, a signed
    exchange; `dedens-sim`'s `tests/notify.rs` a NOTIFY to `dedensd`'s loop over a cut link sent again until
    acknowledged and one never answered ending after its sends; `dedensd`'s secondary tests the primary that
    notified asked first, the NOTIFY during a refresh, the bound; `notify.rs` the serials sent, the counted
    outcomes, a newer serial ending the one under way, at most `IN_FLIGHT`; the config's `notify_to`;
    `tests/notify.rs` a primary reloaded reaching a secondary `dedensd` by IXFR within 3 s (its refresh 2 h away)
    and Knot's captured NOTIFY starting a refresh. Fuzz target `notify_answer`. `just transfer-interop` (outside the
    gate) has Knot 3.6.2 reach the new serial within 3 s of a reload, notified, unsigned and signed.
  - Rejected: `notify` for the targets, as Knot names them (taken by D211's list of who may notify); the
    serial in the NOTIFY compared before a SOA query (§3.7: unsigned, a forger's hint); the zone's NS records
    (choice 13); silence for a denied NOTIFY (§3.10 says ignore and log; REFUSED with EDE 18 tells the
    operator, as a denied transfer does); a queue of every target to one socket each without a zone bound (a reload
    of 10 000 zones with 16 targets would open 160 000 sockets).
- D221 (amends D208; amended by D224, D225) The records of a Kubernetes cluster domain (the Kubernetes phase): what a zone of the cluster
  publishes for its Services and their endpoints, by the Kubernetes DNS-Based Service Discovery specification,
  version 1.1.0 (`kubernetes/dns` `docs/specification.md` at `618ea77a`, "the spec" below, `docs/rfc/list.md`), and
  CoreDNS's `kubernetes` plugin (`plugin/kubernetes`, `35bd9c3c4`) for what the spec leaves open.
  - The zone (amends D208): a zone entry whose versions are built from a mirror of the cluster's Services and
    EndpointSlices (steps 06 and 08), beside the file, the transfer (D215) and UPDATE (D216); each version is a
    D208 `Zone`, answered as any other: AA, denials per RFC 2308 §5 with the apex SOA, no DNSSEC. `<zone>` is the
    cluster domain (§2.1), `<ns>` a namespace, `<svc>` a Service; names compare case-insensitively (§2.1).
  - `<svc>.<ns>.svc.<zone>`: A and AAAA of each address of a ClusterIP Service's `clusterIPs`, both families of a
    dual-stack one (§2.3.1); of each ready endpoint of a headless Service (`clusterIP: None`), the name absent
    (NXDOMAIN) with none ready (§2.4.1); a CNAME to `externalName` for an ExternalName Service (§2.5), nothing when
    `externalName` is an IP address and no SRV or name below it (CoreDNS).
  - `<hostname>.<svc>.<ns>.svc.<zone>`: A and AAAA of each ready endpoint of a headless Service (§2.4.1).
  - `_<port>._<proto>.<svc>.<ns>.svc.<zone>`: SRV for each named port, `<proto>` its protocol in lowercase; for a
    ClusterIP Service one record, the Service's port, target `<svc>.<ns>.svc.<zone>` (§2.3.2); for a headless one a
    record per ready endpoint, the EndpointSlice's port, target the endpoint's `<hostname>.<svc>.<ns>.svc.<zone>`
    (§2.4.2). Priority 0, weight ⌊100/n⌋ and at least 1, n the entries of the name as CoreDNS counts them (one
    per address, D225; CoreDNS `SRV`, `backend_lookup.go`; §2.3.2 prescribes none). An unnamed port has none.
  - PTR: each ClusterIP to `<svc>.<ns>.svc.<zone>` (§2.3.3), each ready endpoint of a headless Service to its
    `<hostname>.<svc>.<ns>.svc.<zone>` (§2.4.3), under `in-addr.arpa` or `ip6.arpa` by nibbles, held in the reverse
    zones the configuration lists (step 06); an address outside them has no PTR here.
  - `dns-version.<zone>`: TXT `"1.1.0"` (§2.2), the zone's TTL (D225).
  - The apex: SOA `ns.dns.<zone>` `hostmaster.<zone>`, refresh 7200, retry 1800, expire 86400, minimum the TTL, its
    own TTL min(TTL, 300) (CoreDNS `SOA`, `backend_lookup.go`); NS `ns.dns.<zone>`, whose A and AAAA are the
    ClusterIPs of `dedensd`'s own Service (CoreDNS `ns.go`; how it is found, step 08). Pod and namespace names:
    D224.
  - _hostname_ (§2.1): the endpoint's `hostname`, else its address with `.` and `:` written `-` and a trailing `-`
    followed by `0` (CoreDNS `endpointHostname`), so every ready endpoint has a name.
  - _ready_ (§2.1): an endpoint of an EndpointSlice of the Service (label `kubernetes.io/service-name`) whose
    `conditions.ready` is true or absent (CoreDNS `endpointsliceReady`). The spec defines it on the v1 Endpoints
    object and the `tolerate-unready-endpoints` annotation; EndpointSlice is their successor, and its controller
    folds `publishNotReadyAddresses` into `ready` (Kubernetes `staging/src/k8s.io/endpointslice/utils.go`,
    `ready := service.Spec.PublishNotReadyAddresses || (serving && !terminating)`), so `serving` and
    `terminating` are not read; the fold is the controller's (`endpointslice-controller.k8s.io`), a manual or mirrored
    slice carries its writer's `ready` alone, so `publishNotReadyAddresses` has no effect on it (D223). A slice of `addressType: FQDN` publishes nothing
    (CoreDNS).
  - TTL: 30 s for every record (kubeadm's Corefile, D225; CoreDNS's built-in `defaultTTL` is 5), set per zone from
    0 to 3600 (CoreDNS's bounds, `setup.go`); a denial's is the SOA's minimum, so the same (RFC 2308 §5).
  - Beyond the spec (§3 allows more records): dedens publishes the spec's records alone, and the pod and namespace
    names of D224; CoreDNS also answers the
    endpoint names of ClusterIP Services and their PTR, SRV at `<svc>.<ns>.svc.<zone>` with every port, and port
    labels without `_` (docs/TODECIDE.md, "Kubernetes names past the spec").
  - Tests: none in this step beyond `repo.rs`; steps 06 and 10 check each record against CoreDNS's captured answers
    (step 01).
  - Rejected: autopath (the search path expanded by the server, from the client's pod: plugins see no client,
    docs/TODECIDE.md "Plugins that see the client"); wildcard queries (`*` labels as a query's wildcard, deprecated by
    CoreDNS); `pods verified` (a pod name answered only when the pod exists, a watch of every pod); the v1 Endpoints
    API (deprecated by Kubernetes for EndpointSlice).
  - Not yet: multicluster names (`clusterset.local`, ServiceImport), zonal topology names, changes pushed to clients
    (DSO, RFC 8490).
- D222 (amends D115) Health endpoints: `health: <address:port>` (no default, no listener) answers kubelet's HTTP
  probes, `GET` or `HEAD` of `/livez` and `/readyz`, on a listener of its own (`apps/dedensd/src/health.rs`). The
  image is `scratch`: no shell for an exec probe, and a DNS probe of the server's own port says nothing of a stage
  that is not ready. The health half of TODECIDE's exporter entry; `/metrics` stays there.
  - The listener: plain HTTP/1.1 on the `dedensd-health` thread, a single-threaded compio runtime (`serve::runtime`)
    that answers connections concurrently, each on a task: no new dependency (no tokio, no hyper; D57's downloads
    are as plain). Bound with the DNS sockets, before the drop of root (D122), so a taken address fails the start;
    the thread starts after it. A changed `health` takes a restart (`Fixed`, as `listen`). An IPv6 address takes
    IPv6 alone (as `serve::bind`). Each connection is read, answered with `Connection: close`, and closed (RFC 9112
    §9.6: the write side shut down, what the client already sent read away until it closes or the head's deadline,
    so that a 400 or 414 sent with the rest of a long head queued is not erased by a reset): no keep-alive, as
    kubelet's prober asks none (`DisableKeepAlives`, `pkg/probe/http/http.go`). The accept loop pauses
    (`ERROR_PAUSE`) only on `EMFILE`, `ENFILE`, `ENOBUFS` and `ENOMEM`, which repeat until something is freed; any
    other error is one connection's, and a pause would be a delay a client causes.
  - Who reaches it, and what that costs: the listener has no access list (a probe is all it answers, and the DNS
    listeners' `action: drop` rules, D91, do not apply); any peer that can route to `health` reaches it, from a pod network (a pod
    address) to the whole node (`0.0.0.0` with host networking). It answers `/readyz` with the names of gates
    closed to any of them, and costs a slot to each. At most `CONNECTIONS` 64 are open at once, each for at most
    `REQUEST_TIME` 250 ms before its head, and `WRITE_TIME` 250 ms for the answer, 500 ms in all: past 64, a
    connection is accepted and closed at once (counted `full`), so one client can hold every slot by opening 64 /
    250 ms = 256 connections a second that send nothing, or 64 / 500 ms = 128 that send a partial head and advertise
    a zero window (a pod with the default `NET_RAW` capability can), and then a kubelet probe is closed too. The cap bounds what the thread holds (a socket and
    a task of a few hundred bytes each, a head 1 KiB at most), not who gets through: this is a bound on accident,
    not a defence. Restrict the listener to kubelet with a NetworkPolicy (step 09's manifests) or bind the pod's
    address; the alternative, an access list, would be a second one to keep for an address kubelet's range moves
    under.
  - Readiness: `Readiness` holds gates keyed by name, each opened once by what it waits for and never closed while
    a handle to it lives. Registering a name that exists returns the same gate, so a build that registers on every
    reload finds it open once it was opened (an open gate stays open across reloads); dropping the last handle
    removes the entry, so a subsystem that goes no longer holds the server unready. A name is a subsystem's
    (`listeners`, `kubernetes`), generic, never a zone's: it is told to any client that asks. The gate `listeners`
    opens once every serving thread has its sockets, just before "serving" is logged. Step 08's Kubernetes gate is
    the next: `Readiness` is created before the first `build` and a clone handed to the reload thread, the source
    registers `kubernetes` in its build and opens it once its first list completes. `/livez` is 200 while the
    `dedensd-health` thread runs, and says nothing of the serving runtimes: a thread that panics ends the process
    (D121), so a wedged one is `/readyz`'s to tell (queries unanswered), not `/livez`'s. `/readyz` is 200 once every
    gate is open, else 503 with `closed: <names>`. CoreDNS splits them (`health` :8080 `/health` with lameduck,
    `ready` :8181 `/ready` once every plugin says); TelltaleDNS serves `/livez`, `/healthz`, `/readyz` on one
    listener (axum); one listener and the Kubernetes names (`/livez`, `/readyz`, as the API server's) are enough
    here. What SIGTERM does to readiness is TODECIDE's.
  - The head (RFC 9112 §2.2, §3): the request line alone, origin-form or absolute-form (§3.2.2: a server MUST
    accept it; `scheme://authority` is stripped, its shape checked and no more), a query ignored, LF alone a line
    end, empty lines before it skipped. Header fields are not read, and `Host` is not checked (RFC 9112 §3.2 has a
    server answer 400 for a request with none or two: a probe's path is what is asked, and the check would refuse
    kubelet's request for no gain). Other path 404, other method 405 with `Allow` (RFC 9110 §9.1 would have 501 for
    a method not recognized: kept 405, the path being a probe's and the method the one at fault), not HTTP/1.x 400
    or 505 (RFC 9110 §15). Bounds: `HEAD_MAX` 1 KiB (414 for a request line longer, only when what there is of it
    reads `token SP /`, else 400; 431 for a header section that takes the head past it, RFC 6585 §5; Go's server
    reads 1 MiB), `REQUEST_TIME` 250 ms for the whole head (408 after; kubelet sends its head in one segment right
    after it connects, and its `timeoutSeconds` default is 1 s for all; CoreDNS waits 5 s), `CONNECTIONS` 64,
    `BACKLOG` 64 (as many as `CONNECTIONS`: a burst finds the queue full otherwise, and Linux drops the SYN, which
    the client sends again after 1 s, past kubelet's timeout; found by the 63 idle connections test on a loaded CI
    runner, with 16. Go's `net.Listen`, which CoreDNS's two listeners use, queues `somaxconn`, 128 to 4096; the loop
    takes each connection at once, so a longer queue would only delay what is closed past 64). No `Date` header
    yet (RFC 9110 §6.6.1). Log: `info` once bound, nothing per probe. Metric `dedensd_health_requests_total` by `path`
    (`/livez`, `/readyz`, `other`) and `status` (an HTTP status, `closed` for a connection that closed or reset before
    a whole head, `full` for one closed past the cap).
  - Tests: `health.rs` the heads of kubelet's prober (Kubernetes v1.36.6) and of curl, captured by
    `testdata/health/capture.go`, read only whole, each refusal and bound, the responses, gates (one held closed
    stays 503, a name registered twice is one gate, a dropped gate is gone), a probe counted over a socket, a
    refusal read to its end and not reset, and the concurrency over sockets: with 2 and with 63 idle connections
    held, their head's time 10 s, a probe is answered within 5 s (so it waited for none: one at a time it would wait
    10 s for each, whatever the runner's load), and past the cap a connection is closed at once and counted, the held
    ones are answered, and a probe succeeds once slots free (the cap holds open connections, not a count that never
    comes back; a probe the server closes as `full` before it has seen the slots freed is tried again, and counted);
    a loom test of `Readiness` (two threads, one gate: the entry lives as long as a handle and is gone with the
    last). `WRITE_TIME` is reached by no test: it needs a peer with a zero window. `tests/health.rs` kubelet's head
    answered 200 once "serving" is logged, `HEAD`, 404, a reload moving `health` warned of and kept. The 503 before
    the sockets are bound is tested at `respond` and `answer` only, not through `dedensd`: the start-up window is
    too short to hit, and step 08's gate, which stays closed as long as its source has not listed, is where the 503
    then 200 is tested end to end. Fuzz target `read_probe`.
  - Rejected: `metrics-exporter-prometheus`'s listener (hyper on tokio, for two paths); the DNS port answering
    probes (a TCP probe says the socket is bound, not that the server is ready); one connection at a time on a
    blocking thread (the first version: a client holding one connection silent held a probe up for its whole head
    time, measured on the built binary: two idle connections made kubelet's 1 s probe time out, which fails a
    readiness probe and, on `/livez`, restarts the pod); a thread per connection (unbounded threads for a probe) or
    a pool (a size to choose, and the same wait once it is full); keep-alive (kubelet sends one request a
    connection).
- D223 (amended by D226) The Kubernetes API's objects (the Kubernetes phase): `dedens-kubernetes`, sans-IO, maps k8s-openapi's
  `Service`, `EndpointSlice` and `Namespace` (`api::core::v1`, `api::discovery::v1`), as kube-rs reads them (step
  07), into typed objects holding the fields D221's records need, by `TryFrom<&T>`. It depends on `k8s-openapi`
  0.29 (no default features) and no HTTP; reading bytes, lists, `continue`, watch events, `Status` and 410 are
  kube-runtime's `watcher` (step 07). k8s-openapi brings `base64` 0.22 and `jiff` 0.2 beside the workspace's 0.23
  and 1.0, two duplicates `cargo deny` warns of, until it moves.
  - k8s-openapi builds for exactly one Kubernetes minor, a `v1_*` feature or `K8S_OPENAPI_ENABLED_VERSION`. The
    library enables no feature; the minor is `K8S_OPENAPI_ENABLED_VERSION = "1.35"` in `.cargo/config.toml`'s
    `[env]`, the oldest minor captured (D220), one value for every build of the workspace and of `fuzz/`. A
    dev-dependency with `v1_35` was rejected: `cargo doc` and `just rapx` build the library alone, without
    dev-dependencies, and would find no minor. No crate enables a feature, `dedensd` included (D226), so the
    environment overrides the file for every build. The file is found from the working directory, so a build from
    outside the repository gets no minor and stops (as the linker settings, D150, D151). The fields
    read are in every minor captured, but not in one shape: k8s-openapi types `EndpointSlice::endpoints` as `Vec` up
    to 1.35 and as `Option<Vec>` from 1.36, which the library and the fuzz target read through the `Items` trait, one
    code for both, and `just check` builds and tests the library and builds the fuzz crate for each minor captured
    (`kubernetes-minors`: 1.35 and 1.37).
  - Boundary: public objects only after the checks the API server's own validation makes (`pkg/apis/core/validation`,
    `pkg/apis/discovery/validation`) on the fields mapped, except where listed below: names, port names and
    hostnames RFC 1123 §2.1 labels as Kubernetes writes them (`IsDNS1123Label`: 63 bytes, lowercase); an
    ExternalName domain names of such labels, a trailing dot allowed, an ExternalName that is an address
    `ServiceKind::ExternalAddress` (D221 publishes nothing for it); an `FQDN` slice's address such a name of two
    labels at least (`IsFullyQualifiedDomainName`); `clusterIPs` addresses or `None` alone (else `clusterIP`,
    CoreDNS `ToService`), read whatever the Service's `type`; an endpoint has an address at least (`Endpoint::addresses`
    is never empty), each of its slice's `addressType` and none of the API's refusals for an endpoint
    (`ValidateEndpointIP`: unspecified, loopback, link-local, link-local multicast); Service ports 1 to 65535 of
    TCP, UDP or SCTP, a slice port's protocol absent TCP; `conditions.ready` absent read as true (D221). A
    required field k8s-openapi finds absent or `null` is its type's default (`addressType` `""`, refused; a Service
    port `0`, refused), an optional one `null` is absent. Of the labels only `kubernetes.io/service-name` of an
    EndpointSlice is read.
  - Departures from the API's checks, each why: (1) an EndpointSlice's port number is not validated by the API
    (`validation.go` checks name, uniqueness and protocol only), so one outside 1 to 65535 is dropped; (2) an
    address is parsed strictly (Rust's `Ipv4Addr` and `Ipv6Addr`, `IsValidIP` of
    `apimachinery/pkg/util/validation/ip.go`):
    before Kubernetes 1.36 the API accepts in an `IPv4` slice (`IsValidIPForLegacyField`, the feature gate
    `StrictIPCIDRValidation` off) leading-zero octets (`010.0.0.1`, which libc reads as octal: one text, two
    addresses) and IPv4-mapped text (`::ffff:10.0.0.1`), and an `IPv6` slice never takes the mapped form; neither is
    read, whatever the minor; a `clusterIP` of that text is refused (the API's sloppy ones stay refused, not guessed
    at); (3) the label rule is lowercase only and 63 bytes, which the API's `IsDNS1123Subdomain` does not cap per
    label for an ExternalName (`validation.go`), a longer label is refused; (4) an unknown Service `type` is read by
    its `clusterIPs`, the API's types being its own to add.
  - Not repeated here, each why: the uniqueness of port names, and of port numbers and protocols, in a Service or a
    slice, and of a slice's endpoints' addresses (this crate maps one object at a time; step 06, which holds them
    together, deduplicates the records it makes); the counts (endpoints 1000, addresses 100, ports, `clusterIPs`: the
    memory bounds given up below); `IsDNS1035Label` for a Service's name (the 1123 label read is a superset: the
    object is kept, a name starting with a digit published); the rest of the API's fields, unread.
  - Refusal is as narrow as the field it concerns: per endpoint, a step coarser than CoreDNS, whose `endpoint.go`
    skips a bad address and keeps the rest of the endpoint (the addresses of an endpoint being one pod's). An
    EndpointSlice port outside 1 to 65535, of a bad name or protocol drops that port; an endpoint whose address does
    not parse as its slice's `addressType`, is one the API refuses for an endpoint, or is absent, or whose hostname
    is no label, drops that endpoint; both go to
    `EndpointSlice::dropped`, an `Invalid` for each, for the caller to count. `dropped` describes the version it is
    read from, not the event: a gauge per slice, or counted when it changes, since an update or a relist repeats a
    bad endpoint it did not change. What makes the object meaningless refuses it whole: its name, namespace, the
    `service-name` label, `addressType`, and for a Service its `clusterIPs`, `externalName` or ports: a `Refusal`
    with its namespace and name as written (the version a mirror holds under that key goes, an update or a deletion
    alike) and the `Invalid` to count by; its `Display` escapes and cuts what it quotes at 253 bytes, the text being
    the API's. The object's `resourceVersion` is not read: the watcher resumes from it, the mirror keys by name.
  - Memory, accepted (user, 2026-12-07): kube-rs reads a watch line of any length (`LinesCodec::new()`,
    `kube-client/src/client/mod.rs:364-367`) and a list body whole, and k8s-openapi holds every field and label of an
    object. The API server is reached over TLS checked against the cluster's CA (step 07): what it sends is bounded
    by what it stores (etcd's value limit, 1.5 MiB of protobuf by default, and its JSON can be longer), not by
    dedens. Given up against this decision's first design (PR #230's own parser): a watch line capped at 3 MiB, the
    API server's `MaxRequestBodyBytes`, an over-long one a relist; a list body capped at 256 MiB; the API's counts
    (endpoints 1000, addresses 100, slice ports 20000, `clusterIPs` 2, Service ports 3 × 65535) enforced while
    deserialising, a sequence past one failing unread; labels other than `service-name` skipped unheld. That parser
    held the worst 3 MiB line at 58 kB to 16.9 MB requested where a line past the counts requested up to 109 MB;
    with kube-rs one hostile or broken API server can make the watch hold what it sends.
  - For step 06: Services and EndpointSlices are selected server-side with `labelSelector` as CoreDNS does (its
    `fieldSelector` is for Pods only), from `labels`; `namespace_labels` is a `labelSelector` on the Namespace watch,
    joined to the objects by namespace in step 06, so the objects keep no labels but `service-name`; an endpoint's
    `addresses` have the first address only used, as Kubernetes sets one per endpoint (issue 106267), and the
    records are deduplicated (a slice may repeat an address or a port the API's uniqueness would refuse);
    `publishNotReadyAddresses` is folded by the API's controller only for slices it manages
    (`endpointslice-controller.k8s.io`), not for a manual or mirrored one (D221).
  - Fuzzed: `kubernetes_object` reads arbitrary bytes with k8s-openapi as each type and as a list of each, then maps
    them, checking that each endpoint and port of a slice is kept or counted, that each kept address is of its
    slice's type and allowed, and that a refusal is shown on one line; seeded with the lists of both minors'
    captures, with a dictionary.
  - Tests: every object of every capture of both minors, list and watch, mapped with none refused; the expected
    objects typed (dual-stack, ExternalName, an FQDN slice, `ready` absent, hostnames); each refusal and drop reached
    by a capture changed, the ranges of `ValidateEndpointIP` of both families, SCTP and an absent protocol, an absent
    `addressType` and port; explicit `null`s (`crates/dedens-kubernetes/tests/`).
  - Rejected: our own JSON parser (PR #230's first design, two reviews passed): kube-rs reads the API with its types
    for step 07 (README choice 2, revised), and parsing the same bytes twice buys nothing; typed `Deserialize` of the
    public objects (an invalid field would fail the whole list, where one object must go alone); a dev-dependency for
    the k8s-openapi minor (above).
- D224 (amends D208, D221) The pod and namespace names of a Kubernetes cluster domain: what the authoritative stage
  answers below `pod.<zone>` and for the namespaces' own names, which no version of the zone holds. The spec has
  none (its §3 allows more); they are CoreDNS's with `pods insecure` or `pods disabled`, `insecure` the default of
  kubeadm's and kind's Corefile (`plugin/kubernetes` `kubernetes.go` `findPods`, `findServices`, `parse.go`, at
  D221's commit).
  - `dedens_server::Cluster` (`cluster.rs`): the namespaces of one version of the cluster, compared without case,
    and its `Pods` mode; `Authoritative::with_cluster(apex, Arc<Cluster>)` gives it to the zone of that apex, a new
    version replacing it (amends D208; steps 06 and 08 fill and swap it). It is an error where the names would
    answer wrongly: `ClusterError::NoZone` when no zone has the apex (a cluster on a misspelled apex would be
    silent), `ClusterError::Signed` when the zone is signed (`Zone::is_signed`, D216's test: a chain or a signature): the
    names carry no signature and no NSEC or NSEC3 proof, which a validating resolver finds bogus (RFC 4035 §5),
    so a signed zone answers them as it does without a cluster, from its own records. A stage without a cluster
    searches nothing.
  - Answered before the zone, with `pods insecure`: `pod.<zone>` NODATA; `<ns>.pod.<zone>` NODATA, NXDOMAIN for a
    namespace that does not exist; `<addr>.<ns>.pod.<zone>` the address `<addr>` writes: only `[0-9A-Fa-f-]`
    bytes (a `.`, `:` or `%` is refused though Rust's parser would read it), with three `-` and no `--` an IPv4
    address with `.` for `-`, else an IPv6 one with `:` for `-` (`fd00--0` and `fd00--` both `fd00::`), an
    IPv4-mapped one its IPv4 address (CoreDNS answers it A, Go's `To4`); A for IPv4 and AAAA for IPv6, to their type
    and ANY, NODATA to another; NXDOMAIN when the namespace does not exist, the label writes no address, or the
    name is longer. Read in place: no allocation.
  - `pods disabled` (`Pods::Disabled`, CoreDNS's `findPods` with `podModeDisabled`, `handler_pod_disabled_test.go`):
    `pod.<zone>` NODATA, every name below it NXDOMAIN, an address or not, `<ns>.pod.<zone>` too, its namespace
    there or not; the namespace names of `svc` as above. The setting is the configuration's (step 08), default
    `insecure` as CoreDNS's kubeadm Corefile and the plan have it; `disabled` is the opt-out.
  - The threat of `insecure`: any `<addr>.<ns>.pod.<zone>` resolves to any `<addr>`, a name a client of the cluster
    can have the server confirm for an address of its choosing: `169-254-169-254.<ns>.pod.cluster.local` is the
    metadata service, `127-0-0-1.<ns>.pod.cluster.local` the loopback. An SSRF filter that trusts the cluster
    domain (an allow-list of `*.svc.cluster.local` and `*.pod.cluster.local`, or one that resolves a name and
    checks the address after a first check on the name) is bypassed, as are the rebinding exemptions of resolvers
    (Unbound's `private-domain`, dnsmasq's `rebind-domain-ok`), which let a domain answer private addresses. Any
    name under the cluster domain answers a private address by design (`svc` names do); the pod names answer
    addresses of anyone's. `disabled` closes it; `insecure` is kept the default for the workloads that use pod
    names, which kubeadm's Corefile enables.
  - The zone must hold no name at or below `pod.<zone>`: such a name is answered by the cluster, the zone's record
    unreachable, though AXFR and IXFR still send it. Step 08's generated zones hold none and refuse UPDATE (D216),
    so a client cannot add one.
  - `svc.<zone>`, and `<ns>.svc.<zone>` of a namespace that exists: NODATA where the zone says NXDOMAIN (CoreDNS
    `findServices`), so no NXDOMAIN denies the Services below (RFC 8020 §2); the zone's answer otherwise.
  - The reply: AA; the record's owner the name asked, its TTL the SOA's minimum, the zone's TTL (D221); a denial
    with the zone's SOA at min(its TTL, minimum) (RFC 2308 §3), `Zone::denial_soa`, borrowed, which the zone's own
    denials use too (D206); not signed (a cluster's zone is not, above); counted `cluster` by
    `dedensd_authoritative_answers_total` (a metric of their own: pod names are most of a cluster's queries, and
    D208's `synthesized` is the zone's DNAME). AXFR and IXFR send the zone alone: these names are not its records.
  - Any address answers in a namespace that exists (`192-0-2-1.labelled.pod`, captured): `pods insecure` asks no
    pod list; `pods verified` is rejected by D221.
  - Tests (`crates/dedens-server/tests/cluster.rs`, `allocations.rs`): CoreDNS's `handler_pod_insecure_test.go` and
    `handler_pod_disabled_test.go` cases, the captured answers of step 01 (D220) for the names of this decision, each
    name form and refused label, each type at a pod name, a zone without a cluster, a cluster refused, the
    allocations of a pod answer, NODATA and NXDOMAIN. Each matches its capture but for the TTL, the zone's SOA
    minimum where CoreDNS has its 30 s, or differs as the next bullet says.
  - Differences from CoreDNS: a name one or two labels below `<addr>.<ns>.pod.<zone>` (`parse.go` reads them as an
    endpoint, or a port and protocol) is the pod's address there, NXDOMAIN here; SRV of a pod name is a record
    there (port 0, its target the name, `backend_lookup.go` `SRV`), NODATA here (docs/TODECIDE.md, "Pod names past
    D224"); ANY at a pod name is NODATA there (capture `pod-name-unknown.ANY`), the pod's address here (one
    RRset, RFC 8482 §4.1); SOA asked of a name below the apex is NODATA with the apex SOA there for every name
    (capture `nothing.svc.SOA`), the zone's own answer here, NXDOMAIN for a name it has none of, as D221 has an SOA
    at the apex alone.
  - What the cluster does not resolve: a CNAME of the zone (an ExternalName Service's) to a name of the cluster is
    not followed through it: the chain ends at the zone, `<addr>.<ns>.pod.<zone>` and an empty `<ns>.svc.<zone>`
    end its answer as the CNAME with NXDOMAIN, the rcode of the chain's last name (D206, RFC 2308 §2.1).
    Recorded, not resolved: a chain through the cluster would make `Cluster` a zone.
  - Rejected: the names as records of each version of the zone (a record per possible address cannot be held);
    reverse names of pods (CoreDNS has none with `pods insecure`); signing a cluster's names (a key in the
    cluster's version, and a proof for every possible address).
- D225 (amends D221; amended by D227, D231) The cluster domain's versions (the Kubernetes phase): in `dedens-kubernetes`, sans-IO, a
  `Mirror` of the Services, EndpointSlices and Namespaces the watches report (step 07 feeds it, step 08 debounces,
  builds and swaps), and `Mirror::build`, an immutable `Version`: the cluster domain's D208 `Zone`, a `Zone` per
  reverse zone the configuration lists, the namespaces held (step 05), the serial, what the bounds left out.
  - Input: `Mirror::apply(Event)` (a resource's `Change`: `Applied`, `Deleted`, or `Refused`, which removes the
    version held under the key, as none is known good, D223) and `Mirror::replace(List)` for a list or relist (kube-rs
    `Init` to `InitDone`); each returns true only when a version built now would differ, as CoreDNS rebuilds only when
    a field its records read changed (`controller.go` `detectChanges`, `endpointsEquivalent`): a slice of a ClusterIP
    or ExternalName Service, or a slice change that keeps its ready endpoints (first address, hostname) and ports,
    changes nothing. Objects keyed by namespace and name, slices grouped by `kubernetes.io/service-name` (none: not
    held); of an endpoint's addresses the first alone is read (Kubernetes sets one, issue 106267). Of a slice the mirror
    holds what the records read alone (ready endpoints' first address and hostname, named ports), so a slice change
    that keeps them is plain equality; the Service of `ns_service` is held whatever the namespace filter (its
    addresses are the NS's), published only where the filter admits it. `Mirror::synced` is true once the three lists
    came (step 08's Readiness), `Mirror::listed` says which did. A bound that left keys out keeps them out until a
    relist: `Mirror::relists` names the resource, sticky, once a key of it is removed while a mirror bound left keys
    out since the resource's last `replace`, which clears it; step 08 restarts the watch of each it names, the relist bringing back what the freed room fits (in API order, not
    by age), and rate-limits those restarts: at most one a resource a minute, with backoff, so that churn at a bound
    does not become a LIST of up to 100 000 objects per removal.
    `Mirror::dropped` sums the slices' `EndpointSlice::dropped` held, by `Invalid`: a gauge, as D223 asks.
  - `Settings`, a plain struct step 08 fills from a zone entry: the zone apex, the reverse apexes, `ttl`
    (`ZoneTtl`, 0 to 3600), `namespaces`, `labels`, `ns_service`, `bounds`, `debounce`. `Settings::validate` refuses a
    reverse zone under neither `in-addr.arpa.` nor `ip6.arpa.` (or one of them), listed twice, or holding or inside the
    cluster domain (`SettingsError`); step 08's configuration parser calls it. Filters as CoreDNS's
    (`setup.go`): `Namespaces::Listed` (`namespaces`) mirrors those namespaces alone; `Namespaces::Labelled`
    (`namespace_labels`) is the `labelSelector` of the Namespace watch, the objects of every namespace mirrored and
    those of a namespace not held left out of a version, so a Namespace that comes after its Services brings them in;
    `labels` the `labelSelector` of the Services and slices watches (step 07), which the mirror never sees fail.
    `Selector` takes the `matchLabels` form alone, keys and values checked as Kubernetes does.
  - Records: D221's, each once per name and data (the API keeps neither ports nor addresses unique, D223); a name
    that passes 255 bytes is left out with its records and counted. `records_per_rrset` is raised to `bounds.endpoints`
    (a name of 5000 addresses is 80 KB of A, past what one DNS message holds: the answer path's size rules apply, not
    the version's); a PTR set is held to the same bound (PTR below). SRV weight: 100 divided by the entries CoreDNS
    counts before it drops repeated records, one per address of a target (a dual-stack ClusterIP Service's one record
    weighs 50, two dual-stack endpoints' 25 each; `backend_lookup.go` `SRV`, step 01's captures), at least 1. An FQDN
    slice publishes nothing (D221 kept): CoreDNS writes a CNAME to its address beside the Service's A and AAAA
    (`manual.A`), data beside a CNAME (RFC 2181 §10.1).
  - TTL (amends D221): 30 s by default, kubeadm's Corefile's `ttl 30` (`cmd/kubeadm/app/phases/addons/dns/
    manifests.go`), which step 01's captures answer with (user, 2026-12-08), not CoreDNS's built-in 5; `dns-version`'s
    too, CoreDNS's 28800 being capped by the Corefile's `cache 30` (`plugin/cache`). SOA minimum the TTL, its TTL
    min(TTL, 300).
  - Apex: SOA and NS per D221, the same `ns.dns.<zone>` and `hostmaster.<zone>` in each reverse zone; the NS's A and
    AAAA the `clusterIPs` of `ns_service`; none named or found: no address, `Version::ns_addressed` false for the
    caller to log. Serial: `next_serial(now, last)`, the clock's Unix seconds (low 32 bits), else the last plus one
    when not ahead of it (RFC 1982 §3.2); a restart starts from the clock, so step 08 starts the serial from max(clock,
    last served + 1) when it keeps a version across restarts, else waits 1 s before the first build: a restart in the
    second of the last build would else reuse a serial a secondary has. A clock stepped back with no kept serial is
    unguarded: the serial starts behind one a secondary has (step 08 may read its secondaries' SOA).
  - PTR: per address inside a listed reverse zone, the most specific, as CoreDNS (`serviceRecordForIP`): a Service's
    address is exclusive, its one PTR to the Service (the first by namespace and name when two share it); an
    address that is no Service's has one PTR per distinct endpoint target (`<hostname>.<service>.<namespace>.svc.<zone>`
    or the like), deduplicated, whichever Services' endpoints it is, at most `bounds.endpoints` of them (the first by
    the age of their Service, then by name, the newest left out and counted in `LeftOut::pointers`: Services sharing
    an address would else make a set past `records_per_rrset`, and no version could be built while they exist; by
    name a newcomer in an early namespace would remove another tenant's PTRs); an address outside them all has none.
  - Bounds (D115), each overridable, each hit counted and the newest key left out, the rest kept correct: Services
    100 000, EndpointSlices 200 000, Namespaces 100 000 mirrored (`Mirror::hits`; an update of a key held always
    lands; "newest" is the order keys came, a relist keeping each held key's place); a Service's ready endpoints, and so
    a name's SRV records, and an address's PTR targets, 5000; a Service's records 65 536
    (`Bounds::records_per_service`), a Service past it left out whole and counted (`Version::left_out`, `oversized`),
    its building stopped as it passes the bound (the bound applies to the work: a Service of 5000 endpoints with 100
    ports would else build 500 000 records to drop them); records of a version 2^20, whole Services left out in the
    order of the keys (`Version::left_out`), the records of a Service counted as made, PTRs that deduplicate or fall
    outside the reverse zones included. The defaults are ten times `thresholds.md`'s tested cluster (`sig-scalability`), the endpoints five
    times what a slice holds at most, a Service's records four times the 15 000 of its 5000 endpoints (two addresses
    and a PTR each), SRV records counting: 11 named ports or more on a Service of 5000 endpoints leave it out whole;
    the version's twice the 100 000 Services in the bench's shape.
  - Strategy, by the bench (`docs/benchmarks.md` "Kubernetes zone build (D225)"): a full build per version, 58 ms
    at 10 000 Services, 318 ms at 50 000 (D231 splices the next version from the last); `Zone::apply` of one
    slice's changes costs 86-96 % of that and needs the
    records the old objects made. `Zone::diff` only for a zone with a `transfer` list (step 08). Debounce defaults:
    quiet 100 ms (D231: 30 ms), at most 1 s of changes waited for, and a minimum interval between builds `Debounce::pause(last
    build)` = max(1 s, the last build's duration), from the end of a build to the start of the next: a build never
    queues behind another (changes that come during a build or the pause make one build after it) and the serial, a
    second a version at most, never drifts ahead of the clock (step 01's churn capture: 78 slice changes in 12 s, up
    to 22 a second); `Settings::validate` refuses a `min_interval` under a second.
  - Memory: a version in service stays until the next is swapped in, so the peak is the mirror, the version served and
    the build in progress, 91 + 117 + 192 = 400 MB at 50 000 Services, about 1.5 GB at 100 000 Services and slices
    (mirror 180 MB, a version of 2^20 records 480 MB, a build 800 MB), 1.7 GB at the 200 000 slices allowed, plus the
    30 MB of a Service's records in progress; an operator sizes the process for that, or lowers the bounds.
  - Tests (`crates/dedens-kubernetes/tests/build.rs`): every CoreDNS answer step 01 captured compared with
    `Zone::answer` (response code, the zone's records, the denial's SOA), but pod names (D224), SOA below the apex
    (D224), a name outside the zone, the apex NS, an empty non-terminal (NOERROR by RFC 8020, NXDOMAIN from CoreDNS), and CoreDNS's FQDN CNAME;
    the watch events applied one by one against their result listed at once, and the answers after them, each event's
    `apply` true exactly when the records changed; each bound; each filter; `ns_service` whatever the filter; the PTR
    of an address two Services' endpoints share, and the bound of an address's PTR targets; `relists`; the
    debounce pause; the reverse zones and the pause validated; the TTLs; the serial. D224's `Cluster` on the generated
    zone: D227's tests.
  - Rejected: incremental versions by `Zone::apply` (above; D231 splices them); the mirror applying `labels`
    itself (the API selects, and
    D223's objects hold no labels); a reverse zone from `ServiceCIDR` objects (not on every cluster).
- D226 (amends D223; amended by D227) The Kubernetes API's watches (the Kubernetes phase): `dedensd` follows the Services,
  EndpointSlices and Namespaces of a cluster with kube-rs (user's choice, 2026-12-07) on a thread of its own, and hands
  each object mapped by `dedens-kubernetes` (D223) over a channel (`apps/dedensd/src/kubernetes/`). Building the
  names is the mirror's (step 06), starting the thread and reading the channel the zone source's (step 08).
  - Dependencies, `dedensd` alone: `kube` 5.3 (`default-features = false`; `client`, `runtime`, `rustls-tls`,
    `ring`; no `ws`, `oauth`, `oidc`, `gzip`, `openssl-tls`, proxies), `k8s-openapi` 0.29, `tokio` (`rt`, and `net`
    and `time`: the I/O driver of hyper's connector and the watches' timers, `enable_all` enabling those built in).
    They bring hyper, tower, tokio-rustls and `jsonpath-rust` (kube-client's `client` feature, for kubeconfig auth
    providers), whose `pest` brings `psm` and `stacker`: `psm`'s build script depends on `ar_archive_writer`
    (Apache-2.0 WITH LLVM-exception, `deny.toml`'s exception, not shipped). The cost, `docs/benchmarks.md`: 209 to
    300 crates in `dedensd`'s tree, the binary 9.0 to 12.1 MiB, build time and resident set there; three crates in
    two versions (`hashbrown` 0.16 and 0.17, `lock_api` 0.5 and 0.4, `ordered-float` 2 and 5): kube-runtime's
    `hashbrown` and `parking_lot`, kube-core's `serde-value`, beside the older ones of `metrics-util` and `flume`
    (`deny.toml` warns of duplicates, it does not refuse them).
  - The minor: no `v1_*` feature of k8s-openapi, `dedensd` included (the step said `v1_35`): a feature fixes the
    minor for every build of the workspace, and a build for another one (`K8S_OPENAPI_ENABLED_VERSION`, as `just
    check`'s `kubernetes-minors` sets it) stops on two minors. `.cargo/config.toml`'s 1.35 (D223) is the one source;
    a build from outside the repository gets none and stops.
  - Runtime: the thread `dedensd-kubernetes-watch` (D227's name; `dedensd-kubernetes` is the source's) runs a
    current-thread tokio runtime, compio untouched; on it one client
    and one kube-runtime `watcher` per resource, joined (`join3`). A watch's panic is caught (`catch_unwind` of its
    future), logged by the panic hook (D121), counted as a failure, and the watch started again, with a list, after
    a backoff: a watch is a task, not the runtime (D121); the panic is counted in `failures`, not under D121's
    `dedensd_task_panics_total{listener}` (a listener's: a watch has none). A restarted watch builds a new `watcher`,
    so it lists first; what it counted (`Progress`: lists done, objects of the list in progress) is kept across
    restarts, so a list after a panic is a relist. Each runs until the channel has no reader: every wait ends by
    looking whether it has one: the backoff of a client not made, of a failure, of a panic; a watch waiting on the API
    server, every `READER_CHECK` (1 s; kube-rs's `watcher` is an `unfold`, so dropping the wait loses nothing), which
    a quiet resource (Namespaces, a narrow `labelSelector`) needs, as nothing else wakes it; and each item of a list.
    Every send fails with none.
  - The channel: flume, bounded at `CHANNEL` 1000 messages, a list being one however many objects it holds and each
    change one; a full channel holds the watch, whose connection then waits in TCP's buffers or is closed by the API
    server, and is resumed or relisted. `Watched` is `List(Listed)` or `Change(Changed)`. `Listed` is one resource's
    whole list (`Services`, `Slices`, `Namespaces`, each a `Vec` of D223's objects): the thread buffers what kube-rs
    hands over from its `Init` to its `InitDone` and sends it whole, so a failed list (kube-rs hands an `Init` over
    before each try) is never sent, a new `Init` drops the partial buffer, and a list is the whole replacement of
    what was held (06's `replace`). An object a list holds that D223 refuses is absent from it, counted
    (`refusals_total`) and logged at `debug`: the mirror has nothing of it to drop. `Changed` is one resource's
    change after the list, `Update`: `Applied(T)` (added or modified), `Deleted(T)`, `Refused(Refusal)` (the object
    of the change refused: what was held of its name goes). D227 replaced these types by the mirror's they mapped one
    to one onto (`Watched` is `List(List)` or `Event(Event)`, a change a `Change`), and the selectors' strings by
    D225's validated `Selector`. The resources are not ordered among themselves. The list buffer is not capped at the
    mirror's `Bounds` (the step's optional cap, declined in the review of 08): a capped list would refuse a cluster's
    whole resource, where the mirror, given the whole list, keeps what its bounds allow and counts the rest
    (`bound_hits_total`, D225); a list is as large as the API server sends, and the read timeout bounds its time.
  - Configuration, top-level `kubernetes:` (`Source`), absent = off, fixed at start (step 08 warns of a change on
    reload, as `health`): `kubeconfig` and `context`, both optional. Neither: kube-rs's `Config::infer()`
    (`KUBECONFIG` or `~/.kube/config`, else in-cluster: `KUBERNETES_SERVICE_HOST`, `_PORT`, the ServiceAccount's
    token and `ca.crt`; a kubeconfig, found or not, comes first: kube-rs's order, kept, so a pod with a mounted
    kubeconfig and a ServiceAccount uses the kubeconfig); either: that kubeconfig and context, never in-cluster.
    Refused: a cluster's `insecure-skip-tls-verify` and a proxy (`proxy-url`; kube-rs is built without one, and
    `HTTPS_PROXY` set refuses a kubeconfig start even where `NO_PROXY` covers the server: it is read in the
    environment, which `dedensd` does not interpret). kube-rs also reads `KUBE_RS_DEBUG_IMPERSONATE` (a user to act
    as) and `KUBE_RS_DEBUG_OVERRIDE_URL` (another server URL) from the environment, for its own debugging: the
    operator's environment is trusted as the kubeconfig is, and neither is documented for users.
    A connection silent for 300 s fails (`read_timeout`, with `reset_reader_on_write`, as kube-rs advises): above the
    290 s after which the API server closes a watch, so a quiet watch ends there first, and it bounds a list, which
    kube-rs bounds not at all and a half-open connection would hold for ever with no log and no metric.
  - TLS: a configured CA (in-cluster `ca.crt`, a kubeconfig's `certificate-authority(-data)`) is alone in the root
    store (`kube-client/src/client/tls.rs:66,106`); without one kube-rs uses the system's roots (rustls's platform
    verifier), which the `scratch` image has none of. The in-cluster token and CA are read again every minute by
    kube-rs (`TokenFile`, `ReloadingVerifier`), as the kubelet rotates them; a client certificate and key are read
    once.
  - Files and the drop (D122): the start, as `user`, right after the drop and before any thread starts, resolves
    the source and builds a client (`kubernetes::check`), so an unreadable file, an unknown context or a failing
    exec plugin fails the start; no request is sent. `dedensd validate` runs it too, as the invoking user: what it
    says of the files is true of that user, not of `user`. The thread resolves it again, each failure warned of,
    counted (`dedensd_kubernetes_client_failures_total`) and retried after the backoff. Everything kube-rs reads or
    runs is read or run without root: the kubeconfig and the client key (who must be readable by `user`), and the
    `exec` plugin a kubeconfig names, at the check and at each token expiry. Run as root it would be a command of
    the operator's file executed with every privilege, before the thing it is checked for is even used; the cost is
    that a file only root can read fails the start, where a root check would have read it (the drop is
    irrevocable, D122: nothing reads it later either). The kubeconfig is the operator's, trusted as `dedensd.yaml`
    is. The drop does not change `HOME`: outside a cluster, with `user`, write `kubeconfig:` (in-cluster needs
    none), as `~/.kube/config` is still root's and fails the start. The exec plugin has no time limit, at the check
    or on the thread, and kube-rs gives it this process's standard input unless the kubeconfig says
    `interactiveMode: Never`, so a plugin that logs in can prompt or hang the start; on the thread it runs blocking,
    on the current-thread runtime, so each token refresh stalls all three watches until it returns. `dedensd validate` runs it as the invoking user: `sudo dedensd
    validate`, or a root `ExecStartPre=`, runs it as root (the `Validate` help says so).
  - Watching: kube-rs's defaults, pages of 500, bookmarks, a watch resumed from its last `resourceVersion` when its
    stream ends or is cut (an API server restart, a dropped connection), a `410 Gone` (an `ERROR` event, or a list
    page's `continue` expired) relisted whole. 06's selectors go to `watcher::Config::labels` (`Selectors`: `labels`
    for Services and EndpointSlices, `namespace_labels` for Namespaces). Every list, so every relist after a 410,
    leaves `resourceVersion` unset: kube-rs's `ListSemantic` default, `MostRecent`, a consistent read as client-go
    does after an expiry, not `Any` (`0`), which a stale watch cache behind a load balancer may answer with the
    version that just expired; tested for both kinds of 410. kube-rs relists on its own after a 410 `ERROR` event (what the
    API server reports, captured); a 410 as the status of a watch start it retries from the same version without end
    (`kube-runtime/src/watcher.rs:692`), so the thread builds the `watcher` again (`gone_at_start`), tested with the
    captured 410 `Status`.
  - Backoff: after any failure, kube-rs's `DefaultBackoff` (800 ms doubled to 30 s, jittered, as client-go's
    reflector), reset when a change comes (`Apply`, `Delete`), not when a list is
    whole: a watch gone again as soon as its list is done (a stale cache) would otherwise relist every 800 ms, each a
    whole list of the API server, the channel and the mirror's rebuild; `DefaultBackoff` resets itself after 120 s
    without a failure, so one failure recovers. Not `default_backoff()` (the step's choice): its `StreamBackoff`
    resets on any event, and with `Init` handed over before each try a list refused again and again (401, 403) was
    retried every 800 ms (43 requests in 50 s, measured); client-go resets after 2 minutes without a failure.
  - Metrics: `dedensd_kubernetes_events_total{resource,kind}` (`list`, `apply`, `delete`: objects received),
    `dedensd_kubernetes_relists_total{resource}` (lists whole after the first), `dedensd_kubernetes_failures_total
    {resource}` (failures and panics), `dedensd_kubernetes_refusals_total{resource,reason}` (D223's
    `Invalid::as_str`; in a list and in a change),
    `dedensd_kubernetes_client_failures_total`. What a slice drops of its endpoints is the mirror's `dropped()`, which
    step 08 exports as a gauge of what the mirror holds: not counted here, where the same slice would be counted at
    each of its events. Logs: `info` per list done (objects counted), `warn` per failure and refusal of a change,
    `debug` per refusal in a list and per message.
  - Memory: what D223 accepts, kube-rs's unbounded watch lines and list bodies, and the objects k8s-openapi holds
    while they are mapped. The channel bounds messages, not bytes: a message can be a whole list, and each relist
    made while a slow reader still has room queues another. The thread's buffer of the list in progress (a `Vec` of
    the mapped objects) is unbounded, unlike kube-rs's page (500 objects); the mirror's bounds (step 06) cap what is
    held, after the list is sent. Peak per resource: the mirror's copy, the buffer being filled, the lists queued in the channel, and
    kube-rs's decoded page (at most 500 objects of full k8s-openapi size, whole only if the API server ignores the
    limit): in a large cluster the buffer, a whole list of mapped objects, is the larger, though each mapped object
    is smaller than its k8s-openapi one. Step 08 drains lists promptly and may cap the buffer at the mirror's bounds.
  - Tests (`apps/dedensd/tests/kubernetes_client.rs`, a loopback API server over TLS replaying D220's captures of
    each minor): in-cluster (environment, token and CA in a temporary directory) and kind's kubeconfig (a client
    certificate and a token, a context not the current one); pages joined; a watch cut mid-line resumed from its
    last `resourceVersion`; `410 Gone` as an `ERROR` event, as an expired `continue` and as a watch start's status,
    relisted; a token file replaced and the next requests carrying it; 401 and 403 retried after a backoff, not
    every 800 ms; a server of another CA refused, no request made; the selectors in every request; a channel of one
    message and a slow reader losing nothing; a refused object absent from a list and a `Refused` change after it
    (a name changed in a capture); the thread ended within its first backoff once its reader is gone, while the API
    answers 401 and while no client can be made, and within seconds while the lists are done and the watches quiet;
    a relist after a 410 asking the most recent version (`resourceVersion` unset), after an `ERROR` event and after a
    watch start's status; the read timeout set; `validate` failing on a missing kubeconfig. Not
    tested: the check's place after the drop (it needs root). Against kind (ignored, recipe in the module docs): every resource listed, a
    Service created and deleted seen, 1000 Services added, resident set printed.
  - Rejected: kube-rs's `tower-test` mock (no TLS, no token file, no configuration inferred: what is tested here);
    the watches on compio (kube-rs is tokio's, and an adapter of our own is what D62 refuses); a multi-thread tokio
    runtime (three watches, one thread); `default_backoff()` and the `v1_35` feature (above).
- D227 (amends D208, D225, D226; amended by D231) The `kubernetes` zone source (the Kubernetes phase): `dedensd` serves a cluster
  domain built from the watches (D226) by the mirror (D225), each version swapped into the authoritative stage as a
  secondary's transferred zone is (D215) (`apps/dedensd/src/kubernetes/source.rs`).
  - Configuration: the connection is the top-level `kubernetes:` (D226), fixed at start; a zone entry's `kubernetes:
    {ttl, namespaces, namespace_labels, labels, ns_service, bounds, pods, startup_timeout_ms}` is a third source,
    exclusive with `file` and `secondary`, `transfer` and `notify` allowed, `update` refused (nothing can add a name
    at or below `pod`, which `Cluster` answers first, D224); a reverse zone is an entry of the same stage with
    `kubernetes: {reverse_of: <cluster domain>}` and nothing else. One cluster domain a process (a second is a
    configuration error, as a `kubernetes` zone with no top-level `kubernetes:`; one added at a reload takes a
    restart: an error logged, the zone SERVFAIL). `bounds` only lowers D225's (D115).
    `pods`: `insecure` by default (kubeadm's Corefile; the user's choice, 2026-12-07) or `disabled`, the opt-out of
    the SSRF hole D224 writes (`169-254-169-254.default.pod.<zone>`), which the configuration docs say. A cluster
    zone is unsigned: the source takes no key. The debounce is D225's defaults, not configurable.
  - Threads (D57): the watches' thread, renamed `dedensd-kubernetes-watch`, sends on its bounded channel to
    `dedensd-kubernetes`, which applies each message to the `Mirror`, drains the channel before each build (a list
    never waits behind one: D226's memory bullet), debounces, builds, leaves the version in its `Slot` and wakes the
    reload thread. The reload thread holds it (`zones.rs`) and builds the configuration again from the text last read
    (`Read::Last`), as for a secondary: one way for a version to reach the queries, NOTIFY (D217) included. The version is not sent: the source leaves it in a `Slot`, replacing
    the one there, and the wake carries nothing (`Wake::Cluster`), so the memory is the version served and the one
    pending, however slow a reload is; the reload thread takes the newest and the next wake finds the slot empty or
    full. A full channel blocks the watches: the API server holds the rest. A change of the mirror's `Settings`
    (the cluster domain, the reverse zones, `ttl`, `namespaces`, `namespace_labels`, `labels`, `ns_service`, `bounds`) at a reload starts a new source (a new
    mirror, listed anew) with a `Slot` of its own, so the versions of the old one go nowhere; the last version serves
    until the new source's first, whose serial goes on from it (`next_serial`); the old threads end once their `Weak`
    is dropped, their watches' connections closed. `pods`, the IXFR history (the zones with a `transfer` list) and `startup_timeout_ms` change no
    version's records or their build: they are applied in place at the reload, with no list asked again, `pods` at
    reading time to the version served (`Generated`), so `pods: disabled` answers the pod names NXDOMAIN at once. Thread `dedensd-kubernetes` holds nothing of
    the API; the watches resolve the connection (`Source::resolve`) themselves, after the drop (D122).
  - D226's types replaced by the mirror's (review of 07): `Watched` is `List(dedens_kubernetes::List)` or
    `Event(dedens_kubernetes::Event)`, a change `dedens_kubernetes::Change`; the selectors D225's validated `Selector`
    (`labels` for Services and EndpointSlices, a `namespace_labels` selector for Namespaces).
  - Relists (D225): `Mirror::relists` names a resource whose bound left keys out once a key of it goes; the source
    asks its watch to list again (`Relists`, a flag a resource the watch takes within a second), at most once a
    resource every 60 s after its last list, the wait doubling while one is wanted at each, up to 15 minutes, back to
    60 s once none is (`Relisting`).
  - Before the first version: SERVFAIL with EDE 14, Not Ready (RFC 8914 §4.15; the user, 2026-12-05: not EDE 24,
    which says a zone failed to load and stays the secondaries', D215) by `Authoritative::with_not_ready`, as CoreDNS
    answers SERVFAIL before its first sync (`kubernetes.go`, `Records`). The first version is built when the three
    resources have listed, or at the startup timeout (default 5 s, CoreDNS's `startupTimeout`, at most 300 s, `0`
    waits for the lists) from what listed, a `warn!` naming the resources not listed; with the Services not listed
    none is built and the zone stays SERVFAIL, as an empty zone would deny every Service with NXDOMAIN. Without a
    version kept, the first waits 1 s at least, so that a restart within the second does not reuse a serial (the clock
    is assumed not behind the last serial: settings changes more than once a second, or a clock stepped back, push
    the serials ahead of it by more, and a restart within that margin can reuse one). The
    readiness gate `kubernetes` (D222) opens once a version built from the three lists serves; taken before the
    old one goes at a settings change, it stays open.
  - A lost watch keeps the last version served and the gate open (an API server restart must not take the DNS down).
    The staleness does not show in `lag_seconds` (set when a version swaps, it keeps its last small value) nor in
    `builds_total` (it stops in a quiet cluster too): it shows in the rate of D226's failure counters.
    `last_list_timestamp_seconds{resource}` is the Unix time of each resource's last whole list (start, a 410, a relist
    asked); it does not move when kube-rs resumes a watch, so it stays old in a quiet cluster too. A build that fails
    keeps the last version; the next change builds again. The cluster domain's apex names (`ns.dns`, `hostmaster`, `dns-version`) too long
    fail at the configuration (`Settings::validate`), not at every build.
  - IXFR history (D214): kept by `Zone::diff` (D231: the splice's changesets) for a zone with a `transfer` list, D207/D214's bound, none without.
    NOTIFY (D217) on each new serial. Replicas each build their own versions, so one serial can name other records
    on another replica: transfers go to one pod (09's chart), and a serial this process did not build gets the zone
    whole (D214's rule for an unknown serial).
  - The swap cost (`docs/benchmarks.md` "The cluster domain's swap"): a change answered 175 ms after its event at
    10 000 Services and 481 ms at 50 000 (debounce 100 ms, build 58 and 318 ms, diff 5 and 26 ms), the swap, built
    to reloaded, under 2 ms with a configuration of the two cluster zones alone (a rebuild from the text last read
    costs what the rest of a configuration costs, which was not measured): D225's debounce rate is kept. D231's
    splice: 108 and 126 ms.
  - Privilege: the token, CA and keys are read by the watches after the drop, by `user` (D122, D226); the deployment
    makes them readable (09). Landlock (`plan/11`): the service-account directory (its `..data` symlink is swapped at
    rotation) or the kubeconfig's files, and TCP to the API server's port.
  - Metrics: `dedensd_kubernetes_builds_total{result}` (D231: `spliced`, `full`, `error`), `_build_seconds` (the build alone: the diff for the IXFR
    history, 26 ms at 50 000 Services, is not in it), `_objects{resource}`, `_last_list_timestamp_seconds{resource}` (Unix
    time of the last whole list), `_lag_seconds` (the first change a version holds received to the version served), `_dropped{reason}` (the mirror's `dropped()`, a
    gauge of what it holds), `_bound_hits_total{resource}` and `_left_out{what}` (D225's bounds, a warning at the
    first); D226's `events_total{resource,kind}` keeps its labels.
  - Tests (`apps/dedensd/tests/kubernetes.rs`, the binary against the loopback API server replaying D220's
    captures): SERVFAIL EDE 14 and `/readyz` 503 naming the gate, then the Services, a PTR, D224's names on the
    generated zone, and 200; an IXFR from a serial never built answered whole; past the startup timeout with the
    Services unlisted still SERVFAIL; a watched change served within the debounce bound, NOTIFY sent, an IXFR of its
    changes; a `410 Gone` relisted with the zone served meanwhile; a watch lost (connection closed, then 500) keeping the
    last version served and `/readyz` 200; a settings change at a reload closing the old watches and going on from
    the last version (the second Services list held: gate open and the old answers served meanwhile, then the
    serial ahead, IXFR of its changes); `pods: disabled` at a reload answering the pod names NXDOMAIN with no list
    asked again; a bound hit warned, no warning otherwise. Configuration errors (`config/authoritative.rs`, a
    cluster domain too long in `dedens-kubernetes`); the rate limit of relists and the resource asked, the first
    version's due time, the pause after a build, the startup timeout without the Services, the metrics described,
    the slot holding the newest version and waking once, only a change of settings starting a source again, the
    tuning applied in place, the `ns_service` warned of on the transition only, the thread ending with its source
    while running (`source.rs`); `pods` applied at each reading (`zones.rs`).
    Against kind: the recipe in `source.rs`'s module docs.
  - Rejected: a source per zone entry (the reverse zones are the cluster domain's: one mirror builds them all); a
    version applied to the stage in place (D208's zones are immutable `Arc`s, a rebuild is under 2 ms); the startup
    timeout serving an empty zone (above); EDE 24 before the sync (above).

- D228 Example manifests for a cluster domain server (the Kubernetes phase): `deploy/kubernetes/`, applied with
  `kubectl apply -k`, run `dedensd` beside CoreDNS, which forwards the cluster domain and the Services' reverse zones
  to it (D227); `deploy/kubernetes/README.md` is the guide. Tried on kind 1.37 (containerd 2.3, kindnet) under Pod
  Security `restricted` enforced.
  - Files: `namespace.yaml`, `rbac.yaml`, `config.yaml` (a ConfigMap), `deployment.yaml` (with a PodDisruptionBudget),
    `service.yaml`, `kustomization.yaml`, and `networkpolicy.yaml` outside the kustomization (its `cidr` is the
    nodes' subnet, and a CNI that does not enforce NetworkPolicy gives nothing for it). No Helm chart and no
    replacement of `kube-system/coredns` (the phase's choice 5): the values that differ (domain, Service CIDR,
    families, nodes' subnet, image tag) are those the README names.
  - RBAC: a ServiceAccount, a ClusterRole `list` and `watch` on `services`, `namespaces`, `discovery.k8s.io`
    `endpointslices`, nothing more (`kubectl auth can-i` as it: `get`, `create`, `endpoints`, `pods` and `secrets`
    refused), and a ClusterRoleBinding. **Not** namespaced Roles when `namespaces` limits the zone: D226's client lists
    and watches the whole cluster (`Api::all`) and the settings filter what the zone holds, so a Role would be
    refused at the first list (`docs/TODECIDE.md`, "Kubernetes: watches per namespace").
  - Pod: `runAsNonRoot`, the image's user and group 10001 (`USER 10001:10001`), `fsGroup` 10001,
    `seccompProfile: RuntimeDefault`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, every
    capability dropped. No `emptyDir` on `/var/cache/dedensd` or `/var/lib/dedensd` (the plan had them): a cluster
    server with no cache, no secondary zone and no state to keep writes nothing, which the pods on a read-only root
    showed.
  - Port: the container listens on 1053 and the Service maps 53 to it, as the user chose (2026-12-05): no capability
    and no sysctl for a port below 1024. A runtime that sets `net.ipv4.ip_unprivileged_port_start=0` (containerd's
    `enable_unprivileged_ports`, kind's) allows 53 and the README says to change `listen` and the ports together.
    `listen` has both families, `health` (D222) one, the pod's primary: 8053.
  - `io_uring`: `RuntimeDefault` refuses `io_uring_setup`, so the pods serve on `poll` (D107, D174), the `serving`
    event and the warning say so. A `Localhost` profile allowing `io_uring_setup`, `io_uring_enter` and
    `io_uring_register` is documented and not shipped: a profile is a file on every node.
  - Config: `access: {allow: [0.0.0.0/0, ::/0]}`, the zones being answered to every client whatever `access` says
    (D208) and no stage after them: the start would warn of the default (D91) at each listener otherwise. `threads:
    2`, as a pod with no CPU limit sees every core of its node. `kubernetes: {}`, the token and CA of the
    ServiceAccount (D226), projected by kubelet (`automountServiceAccountToken: true`). The ConfigMap is read at the
    start of a pod: a change of it takes `kubectl rollout restart` (SIGHUP is the reload, and nothing sends it).
  - Secrets (TSIG keys, D211): `defaultMode: 0400` and `fsGroup`: kubelet makes the file root's, group-readable, which
    D115's check passes quietly (root-owned, the process in the group), the others-readable one it refuses. Tried: no
    warning at the start. For a secondary only; not shipped.
  - Zone transfers go to one pod. Replicas build their versions apart, the same records under serials that differ
    (D227), so a secondary names the address of a pod (the headless Service `dedensd-pods`, port 1053), never the
    ClusterIP: a transfer or an IXFR through the Service could ask a replica for what another holds.
  - Probes: `startupProbe` on `/readyz` for 60 s (the lists of a large cluster), `readinessProbe` `/readyz`, `livenessProbe`
    `/livez` (D222: a restart for a stuck process, never for a slow or lost API). `preStop` is a `sleep` action of
    5 s (the image has no shell; CoreDNS's `lameduck` is 5 s) while kube-proxy and the EndpointSlices still send
    queries and SIGTERM closes the listeners at once (D222). `maxUnavailable: 0`, 2 replicas, a PodDisruptionBudget
    `minAvailable: 1`, a topology spread over nodes `ScheduleAnyway` (a preference: one node, as kind, or a tainted
    one, must not leave a pod unscheduled). Resources: kubeadm's CoreDNS values (100m, 70Mi, 170Mi limit) until
    `docs/benchmarks.md` has the memory per 10 000 Services.
  - NetworkPolicy: 1053 from anywhere, 8053 from the nodes' subnet alone (D222: the health listener has no access
    list). kindnet enforces it, and kubelet's probes still pass from the node network.
  - The image: `ghcr.io/spnngl/dedensd` with no tag, set by `kustomize edit set image`: the release workflow
    publishes version tags only, and v0.1.0 predates the `kubernetes` source.
  - Tests: `apps/dedensd/tests/manifests.rs` reads the ConfigMap's `dedensd.yaml` with `dedensd::read_config` as the
    binary does, and checks that the container's ports, the probes, the Services' target ports, the user of the
    `Containerfile`, the mount path of its entrypoint, `ns_service`, the RBAC rules and the NetworkPolicy's ports
    agree, the Pod Security fields, and the kustomization's list. Against kind 1.37 (the day's recipe, README "Send
    the zones to dedensd"): `kubectl apply --dry-run=server` then apply; two pods ready under `enforce: restricted`;
    `can-i` as the ServiceAccount; the names of D221 (a Service, `ns.dns`, a PTR, an SRV) answered through
    CoreDNS's forward; a Service created while the pods were scaled to zero answered once they were back; a rolling
    restart under 250 queries in 25 s lost none; the NetworkPolicy blocking another pod's 8053 and not kubelet's
    probes; a TSIG Secret mounted without a warning.
  - Rejected: a Helm chart (choice 5); replacing CoreDNS or editing its ConfigMap in the shipped files (the stub-domain
    block is the user's edit); a `Deployment` on port 53 with `NET_BIND_SERVICE` (a capability for a port the Service
    can map); a seccomp profile shipped for `io_uring`; `emptyDir` volumes nothing writes; a NetworkPolicy in the
    kustomization (a wrong subnet fails the probes on a CNI that enforces it); a DaemonSet (the Service balances
    over any pods, and the API's load is the pods').

- D231 (amends D207, D215, D216, D225, D227, D230) Incremental versions (the Kubernetes phase): a version is made from the
  last by building again only the names a change touches and copying the other nodes, not by a build of the whole
  zone. D227's change lag, 481 ms at 50 000 Services, was mostly the full build (318 ms) and the diff (26 ms).
  - `dedens-zone` (`splice.rs`): `Zone::splice(&Changeset, &Limits)` gives what `Zone::apply` gives;
    `Zone::replace(&[Unit], records, &Limits)` replaces the records under each `Unit` (`Name`, or `Below` a name)
    and returns the zone with its changeset (`Updated`). Both take the nodes in order, copy each a change leaves
    alone, and build the touched names with `Builder`'s steps (its checks, the empty non-terminals, the glue), the
    keys copied by runs with the nodes (`keys.rs` `Spliced`). A copied node keeps what the last build found, so a
    change to a signed zone, at or below a cut, or of a type of `UNSPLICED` (DNAME, DNSKEY, NSEC, NSEC3, NSEC3PARAM)
    goes to `Zone::apply` (`splice`) or returns `None` (`replace`), as one whose names fail a check does, or one past
    the zone's `Limits`; the report warns of the touched names alone.
  - `dedens-kubernetes` (`next.rs`): `Mirror::build_next(serial) -> Next { version, changes }`. `apply` marks the
    Services a change reaches (`touch`: the Service, the Services of a slice, before and after; `touch_namespace`
    under `namespace_labels`); `build_next` replaces each such Service's names (`Unit::Below`), the apex's three
    (`Unit::Name`: the SOA, `ns.dns`, `dns-version`) and the PTR owners of the addresses held or now held, in their
    reverse zones, and returns each zone's changeset. A full build (`changes` `None`) at the first version, after a
    relist (`relists`, a `replace`), while a Service is left out by a bound, when the version nears
    `bounds.records`, or when `replace` declines: the relist is the safety net (user's choice, 2026-12-11), with no
    periodic comparison in a release build. Debug builds assert the spliced version equals `Mirror::build`'s and
    its changes are the difference of the versions (`Changes::between`).
  - Versions share what a copy leaves alone, in every authoritative zone (D204, D206): a node's name is
    `Name`'s `Shared` form (`Arc<[u8]>`, `into_shared` at `finish`), its RRsets an `Arc<[..]>` and its hosts an
    `Option<Arc<[Host]>>`, so a copied node is a few counts, its hosts copied only when one moved. A deep copy made
    `build_next` 55 ms at 50 000 Services under the image's musl and mimalloc (a Linux VM on the M5; 10.7 ms with
    macOS's allocator), some 300 000 allocations; 22 ms with sharing. The plan gated sharing on 20 ms on the M5's
    allocator; the image's is the one that ships, and the user took it as the gate (2026-12-12).
  - The mirror's address index keeps each address's PTR targets in a sorted vector (a `BTreeSet` each before):
    24.5 MB at 50 000 Services, 62 MB before; `build_next`'s peak allocation 10.5 and 53 MB at 10 000 and
    50 000 Services against `build`'s 42.3 and 210.2. The user accepted the 24.5 MB over the 15-20 MB planned
    (2026-12-12).
  - `dedensd` (amends D227): the IXFR history takes the spliced changesets (`History::with`), `Zone::diff` only after a
    full build; `builds_total{result}` is `spliced`, `full` or `error`, and `_build_seconds` holds the splice.
  - UPDATE (amends D216) and IXFR in (amends D207, D215): `Zone::update` and a secondary's IXFR, from the wire or the
    journal at a start, splice their changeset (`Zone::splice`): `update_dedens` (one address added in the
    100 000 records of `load_dedens`) 2.1 ms, 31.5 before.
  - The debounce's quiet is 30 ms (D225's 100 ms): the controller writes a dual-stack Service's two slices 4 ms apart
    at the median, 23 ms at most (40 syncs on kind 1.37), and one version must hold both, as a second waits the
    pause, 1 s. The lag holds the quiet whole: at 100 ms the user's bound, 150 ms p50 at 50 000 Services on D230's
    machine, is missed. Inferred, not measured on the final code: the 100 ms run was before sharing (333 ms p50);
    the final code's 139 ms at 30 ms gives about 209 ms at 100 ms. The user took the inference (2026-12-12). The margin is 7 ms over the worst gap seen, on an idle kind: a controller made slow by
    load writes the two slices further apart, and a second version follows, a second late, which is a cost
    in lag only: both versions are correct, and no counter tells how often it happens.
  - Cost (`docs/benchmarks.md` "Kubernetes zone build (D225)", "The cluster domain's swap", D230's lag), M5: one
    Service changed spliced in 1.3 and 6.7 ms at 10 000 and 50 000 Services (`Zone::replace`), `build_next` 1.4 and
    7.1 ms, the full build 60 and 329 ms; a change answered 39 and 47 ms after its event (175 and 481 before). D230's
    machine: 71 and 139 ms p50, p99 91 and 171 (0.36 and 1.5 s before), CoreDNS 18.
  - Tests: `crates/dedens-zone/tests/splice.rs` (each case `apply` takes, and a proptest of random changes against
    `Zone::from_records`), `crates/dedens-kubernetes/tests/next.rs` (each event's kind, the bounds, the relist, and a
    proptest of random events against `Mirror::build`), the fuzz target `kubernetes_splice`, `source.rs`'s
    `a_relist_builds_in_full`; the answer-path benches unchanged or faster, D213's within the noise (saturation
    medians 3 to 5 % lower, CPU a query alike).
  - Rejected: a persistent tree of nodes shared by versions (every search reads the nodes as one sorted slice, and
    the copy of the vector left in `build_next` is within the bound); a comparison with a full build every N versions in a release
    build (twice the cost, and the relists already rebuild); `Zone::apply` of the mirror's changes (D225: it needs the
    old records and costs a build); a checked `Local` changeset type (one outside it refused), rejected for falling back to
    `Zone::apply` instead; a quiet of 20 ms (the 23 ms gap splits a sync in two
    versions, a second apart).

- D232 (amends D204, D214) A transfer out's time, `TRANSFER_TIME`, is tested on a stepped clock, not by a deadline the
  simulator sets: `send` (`serve/tcp.rs`) takes the deadline as a parameter, so a unit test gives it one the thread's
  clock reaches.
  - Test: `serve/tcp.rs` `a_transfer_past_its_time_is_cut_and_counted` starts an AXFR of the root zone on a `Thread`
    whose `Io` is Compio with a clock the test moves. The sender stops at the 128 KiB queue (`TCP_QUEUED`); the test
    plays the writer, taking the queue and telling of room, once with the clock a second before the deadline (more
    messages made, no count) and once at the deadline, or a second past it: `send` returns `false`, makes no message
    and counts `transfers_total{type=axfr, outcome=cut}` 1. The two deadlines hold the comparison's boundary: at it
    the transfer is cut.
  - The 120 minutes, BIND's `max-transfer-time-out` (D214), are not run, nor is the whole connection: the bound is one
    comparison in `send`, and the test reaches it. What a reader too slow for it looks like on the wire is D214's
    `TCP_WRITE` and D204's flood (a write held 10 s is cut by the write timeout, not by this bound).
  - Rejected: the deadline a field of the thread, which the simulator sets short (D214's default in
    `docs/TODECIDE.md`): a knob only tests set; and a flood cannot reach the 120 minutes unshortened: the root zone,
    the largest captured, is some 20 writes, under 4 minutes at 10 s each, and 120 minutes takes some 720 writes,
    a zone of 45 MB.
- D235 (amends D204, D209) The NSEC3 salt has no bound of its own: an authoritative zone keeps D209's one bound,
  150 iterations, and loads any salt the RDATA holds, up to 255 octets.
  - Measured (`reply_signed`, `docs/benchmarks.md`): an NXDOMAIN with DO hashes one name, the next closer, in
    `blocks(name + salt) + iterations × blocks(20 + salt)` SHA-1 blocks. 0.58 µs at 0 iterations and no salt
    (1 block), 0.87 µs with 255 octets (5), 14.8 µs at 150 and no salt (151), 59.7 µs at both (755). The salt
    multiplies the iterations' cost by at most 5; alone it costs 0.3 µs. The dearest zone the load takes answers
    17 000 denials a second on a core, and loads in names × 2 × 755 blocks, 34 minutes at the 2²⁴ names of
    `Limits::names` (7.6 minutes at 150 and no salt).
  - Why no bound: what the salt multiplies is iterations, which load with `WarningKind::Nsec3Iterations` above 0
    already; RFC 9276 §3.1 asks for no salt as a SHOULD NOT to operators, and RFC 5155 §3.1.4 allows 255. No server
    bounds it: BIND warns of iterations above 50 at load (`lib/dns/zone.c`, "excessive NSEC3PARAM iterations") and
    serves them, Knot 3.6 refuses iterations above 256 (`src/knot/zone/contents.c`), NSD neither; their salt
    settings stop at 255 (Knot's `nsec3-salt-length`, BIND's `salt-length`). Validators bound iterations only
    (Unbound 150, BIND 50; D74), and D106 counts the salt's blocks rather than refuse it, so a zone of 150 iterations
    and a long salt validates: a refusal here would refuse a zone that works everywhere else, for a factor 4.
  - Floods (D204's table): a random-subdomain flood is a stream of ordinary NXDOMAINs, a quarter of the root mix of
    D213; RRL (D113) counts every query whatever its name, 1600 a second for a /24, so one network spends at most
    96 ms of a core a second at the dearest zone and 1 ms at the default. D117's budgets are the resolving side's:
    a zone's answer sets off no upstream work.
  - Rejected: a bound in blocks, `(1 + iterations) × blocks(20 + salt)` at most 151, the cost of 150 iterations and
    no salt (refuses what validates, as above); a warning on any salt (the cost is the iterations', already
    warned); a bench of denials over chains of 10² to 10⁶ records (`docs/TODECIDE.md`): the lookup is a binary
    search, some 20 comparisons of 20-byte hashes at 10⁶, against a hash of 1 to 755 blocks; a simulator scenario
    of random names against RRL: the limit does not read the name, and `access.rs` tests it.
- D236 (amends D123) The UDP replies queued while no send is in flight go out together, by one non-blocking
  `sendmmsg` on Linux (`Udp::try_send_many`, `serve/udp.rs`'s `send_at_once`); a lone reply keeps D123's `sendto`,
  and what the socket refuses still goes on the ring. Off Linux `try_send_many` is the trait's default, a
  `try_send_to` a reply. A wrapper that forwards `try_send_to` but not `try_send_many` (the simulator's socket and
  some tests' do) falls back to it on Linux too: one system call a reply, as before.
  - Measured (`docs/benchmarks.md`, "Batched UDP sends"), the bench machine, `authoritative`, a temporary count
    of the replies a wake-up of `send_replies` finds: at the common rate (42 000 q/s) a median of 3, at saturation
    64, the queue's bound. With them, `dedensd` alone on core 0, A/B/A' of three rounds: `sendto` 1.0 a query →
    `sendmmsg` 0.23 and `sendto` 0.06, the kernel's cycles 38 349 → 34 864 a query (A' 37 755), the cgroup's CPU
    11.84 → 11.48 µs (A' 11.74, lower in each round). Its saturation row, 71.6k → 72.8k q/s (A' 69.4k), is within
    the A/A gap. `just bench-compare authoritative 1`, three runs each in turn, does not resolve the change: Knot
    rose 3.8 % between the same runs as `dedensd`, and the ratios, 0.83-0.86 → 0.82-0.89 of Knot's, overlap, within
    the harness's A/A noise (1.10).
  - Why: three quarters of a query's cycles are the kernel's (D237), and a reply paid a system call's entry, exit
    and file lookup of its own; a batch pays them once.
  - Rejected: io_uring's batched submission (the serving loop's ring sends cost a turn of the runtime and an
    `io_uring_enter` at a low rate, D123's reason for `sendto`); a `sendmmsg` of one reply (the same system call
    and a header more); keeping the message vectors between batches (the user instructions it adds, 2.9 %, are
    within the user cycles' noise).
  - A count out of `Udp::try_send_many`'s contract, 1 to the replies given, cannot hang nor panic the sender:
    `send_at_once` clamps a count too high, and reads a 0 as a full socket: the replies go on the ring.
  - Tests: `io.rs` (`sending_many_stops_at_the_first_failure`, `the_default_sending_many_stops_at_the_first_failure`),
    `serve/udp.rs` (`a_lone_reply_goes_out_at_once`, `replies_with_no_send_in_flight_go_out_at_once_together`,
    `replies_a_socket_filling_up_refuses_go_out_on_the_ring`, `a_failed_send_costs_only_its_reply`).
- D237 (amends D206) The bisections keep comparing lookup keys with the slices' `Ord`, `memcmp`, on the musl binary
  too, and the closest encloser of an absent name keeps its second bisection (D206's Algorithm): a word-wise key
  compare with step 04's parent walk saves about 0.2 µs a query, under the speed-up's 0.3 µs gate.
  - Measured (`docs/benchmarks.md`, "A word-wise key compare on musl"), the bench machine, the harness's musl
    binary, `main` against the pair: a lookup 114 → 75 ns, `answer_zone` 0.5 to 0.8 of `main`, `reply_zone` 0.66
    to 0.93; at 30 000 q/s 1 361 fewer user instructions a query (7.8 %) and 848 fewer user cycles of about
    55 000, 0.22 µs; the cgroup's CPU 14.63 → 14.47 µs, within its A/A. `just bench-compare authoritative 1`
    does not resolve it (`main`'s saturation medians spread 0.69 µs a query).
  - Why: the gate is the speed-up's (`docs/benchmarks.md`, "What the speed-up left"), and the ceiling was under it:
    `memcmp` was 2.7 % of the samples, 0.33 µs a query, and three quarters of a query's cycles are the kernel's.
    The pair also costs a splice and `build_next` (D231) 15 to 25 %: the parents are found again over the zone.
  - Revisit when a profile puts the bisections' compare past 0.3 µs a query (longer names in the zones served,
    or the kernel's share cut further than D236's batched sends). The pair is local, not merged (`df6499d7`,
    `4ab37302`).
  - Rejected: each half alone (the walk 162 → 121 ns a lookup, the compare 76, the pair 75, so each under the
    pair's 0.2 µs); a compare of keys padded to whole words (slower on short keys, `h4000.example.` 210 → 370 ns).
