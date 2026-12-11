# To decide

Open questions, each with its proposed default. Once answered, record the outcome in
[`decisions/`](decisions/README.md) under a new number and delete it here.

## Server forwarder

- Plugins that see the client (aardvark-dns's per-network views, `src/backend/mod.rs:62-116`; CoreDNS's `pods
  verified` and autopath): `Plugin::answer` takes the query alone (`crates/dedens-server/src/plugin.rs:14`), the
  client address reaches the access check only (D91). The Kubernetes zone needs none (D221 rejects autopath and
  `pods verified`). Default: pass the address to plugins with their first user.
- Private names past the `tlds` stage: RFC 6761 §6.2 asks caching servers for an option to resolve `test` names
  upstream, and a network may delegate an `internal` zone to its own servers; the stage answers `test` names
  NXDOMAIN whatever DO, and `internal` names NXDOMAIN without DO, as an absent TLD, so only a stage before it (hosts)
  or no `tlds` stage reaches them
  (D128). Default: a `pass:` list of names on the `tlds` stage, sent on as the absent TLDs with DO are.
- A QUIC endpoint whose worker panicked (D89, D121): the panic stays in a compio task, the endpoint goes deaf and
  `wait_incoming` never ends, so `dedensd` serves no DoQ or DoH over HTTP/3 on that socket and sees nothing. Detecting
  it needs a probe of the endpoint (a watchdog sending itself an Initial) or a compio change. Default: a compio
  change to surface worker panics, once one is proposed upstream.
- compio's cancel of a dropped operation (`compio-driver` `sys/driver/iour/mod.rs`, `cancel`) only warns when the
  submission queue is full and drops the `AsyncCancel`: a multishot receive dropped by a listener's restart
  (`supervise`, `apps/dedensd/src/serve/isolate.rs`) then stays armed beside its replacement and takes datagrams
  nobody reads. Default: a compio change that retries the cancel after the next submit, proposed upstream.
- compio's buffer ring (D49) publishes its tail without a release store (`compio-driver`
  `sys/buffer_pool/iour.rs`: an `unsync` `AtomicU16`, which ignores orderings). The kernel reads the tail with acquire,
  so on arm64 it may see a new tail before the entry's address, length and id, and fill a buffer a task still reads:
  a reply to the wrong question, or compio's panic "Buffer should not be in use". Never seen. A fix is written
  (compio `e0e0ae5e`, branch `fix/buffer-ring-release`). Default: propose it upstream, take it with the release.
- A TCP reply's write deadline (D47) runs from the moment the queue was last empty (`write`,
  `apps/dedensd/src/serve/tcp.rs`): a fast reader under sustained pipelined load never empties it, and is closed
  `TCP_WRITE` (10 s) after its burst began. Default: start the deadline again after each completed write, so it
  bounds a stalled write, not a busy connection.
- Bare `spawn`s in `dedens-net` whose panics nothing logs or counts (D121): the pools' tasks through `Io::spawn`
  (D134; compio's in `crates/dedens-net/src/io.rs`), `receive` of `crates/dedens-net/src/udp.rs`, `run` and `read`
  of `crates/dedens-net/src/tcp.rs`, and the HTTP/3 driver of `connection` in `crates/dedens-net/src/http3.rs`.
  compio hides each; the client of a query then times out. Default: a `dedens-net` helper like `Origin::spawn` (a
  counter by name), once a second user of it exists.
- Export of `dedensd_task_panics_total` and `dedensd_listener_restarts_total` (D121): no exporter is installed
  (D30), so the counts go nowhere but the log. Default: with the Prometheus exporter.
- Upstream TCP: a connection pool per upstream (size, idle timeout, reuse across workers) instead of D27's one
  connection per server? Default: decide with the forwarder's load tests.
- The TCP pool gives up connecting at its idle timeout, `TCP_IDLE` = 10 s (`crates/dedens-net/src/client.rs:42`,
  `run` in `crates/dedens-net/src/tcp.rs`), whatever the exchange's tries and timeout (3 × 5 s by default). A
  server that drops SYNs ends the exchange in `TcpError::Connect(TimedOut)` 10 s in, during the third try, not in
  `Failure::TimedOut { sends: 3 }` at 15 s; other options give either. D134's simulation found it:
  `a_tcp_query_to_a_crashed_resolver_gives_up_connecting_at_the_idle_timeout`, `crates/dedens-sim/tests/baseline.rs`.
  Default: connect within the try's deadline, and count a connection that does not open as a timed-out try.
- Blocklist lookup of a 127-label name (D110): audit P4 asked it to cost under 3 times one of 3 labels; it costs
  5 times (`benches/blocklist.rs` `lookup`, `docs/benchmarks.md`), 15 times less than before. The rest is the walk
  that finds where each label starts: a name is read from its front, label by label, ~1.3 ns each. Default: as
  is, the name is the client's choice but 0.2 µs; store the label offsets in `Name` (a `dedens-proto` change) only if
  a profile of `dedensd` shows the walk.

- `trust_upstream_ad` (D114 clears upstream's AD without `dnssec: validate`): an opt-in per forward stage to pass
  it on (RFC 4035 §4.9.3), allowed only when every server of the stage is authenticated and encrypted (tls://,
  quic://, https:// with a trusted certificate); the cache would then store such answers with a verdict of their
  own, not `Unchecked`. Default: not offered; add when a deployment that cannot validate needs AD.

- HTTP/3 byte budget (D119): `dedensd` sends `GOAWAY` to an HTTP/3 connection after `BUDGET` bytes received, as h3
  0.0.8 buffers a frame of any declared length. A fix is written for hyperium/h3 (a declared length above a bound is
  refused before the frame is buffered, unknown frames discarded). Default: replace the budget (`src/serve/h3_budget.rs` and
  its sweeper) by the fix once an h3 release with it is in compio's `h3` feature and `apps/dedensd/tests/doh.rs` passes
  without it; keep the windows. Until then the rotation of honest connections stays.
- The client's side of the same (D119): the server a client dials is trusted by its operator, but h3 reads its control
  stream for the connection's life with no bound on a frame. Default: none; add the budget to `Dialer`'s HTTP/3
  connections if a deployment dials servers it does not run.

- Service manager (D122): `dedensd` drops root itself with `user:`, but a unit should not start it as root at
  all. A systemd unit: `DynamicUser=yes` or `User=`, `AmbientCapabilities=CAP_NET_BIND_SERVICE` and
  `CapabilityBoundingSet=CAP_NET_BIND_SERVICE` (no `user:` in the file: nothing to drop), `NoNewPrivileges=yes`,
  `ProtectSystem=strict`, `CacheDirectory=dedensd` for the downloads `dir` (D104) and `StateDirectory=dedensd` for
  `state_dir` (D128), `ExecReload=kill -HUP $MAINPID`
  (D55), and a `SystemCallFilter` that allows `io_uring_setup`, `io_uring_enter` and `io_uring_register`, or the threads
  serve on `poll`. Default: write the unit with the packaging phase (Kubernetes' `securityContext` is D228's). Socket activation (`LISTEN_FDS`) would let the unit bind :53 and start `dedensd` unprivileged, with no `user:`
  and no `AmbientCapabilities`; default: with the unit.
- The Prometheus exporter (D30): the counters go nowhere. TelltaleDNS serves `/metrics` beside its probes on one HTTP
  listener (`crates/telltale/src/http.rs`, axum). Options: `metrics-exporter-prometheus`'s own listener (hyper on
  tokio; tokio and hyper are in `dedensd` since D226, on the Kubernetes thread, so it adds a listener and a runtime,
  not the stack), or its recorder rendered as `/metrics` by D222's `health` listener. Default: the second; the
  entries waiting on the exporter follow it. Decided by `cargo tree` and a bench of the recording on the hot path.
  The health endpoints are D222's.
- Conditional forwarding: a domain or reverse zone sent to its own servers (a home's `lan` to its router, a company's
  domain over its VPN); TelltaleDNS picks the upstream group by longest suffix
  (`crates/telltale-upstream/src/router.rs`). D23's router stage would branch by zone, not built. Options: the
  router, or a `zones:` list on `forward` that passes other names on, so the pipeline stays a chain (one forward
  stage per zone, the catch-all last). Default: `zones:` on `forward`; the router when a branch needs stages of its
  own. Under `dnssec: validate` a private zone below a signed one needs a negative trust anchor.
- Upstream choice and health (D41: servers asked in order, the next on a failure): a dead first server costs each
  query its timeout. TelltaleDNS has failover, round robin, weighted, fastest, parallel and hedged groups
  (`crates/telltale-upstream/src/group.rs`) and a breaker per server: 3 failures in a row, or over half of the last
  50, skip it 10 s doubling to 5 min, then one probe (`health.rs`). Default: the breaker, the order kept; fastest
  (smoothed RTT, as Unbound) or hedged when a bench with a slow upstream shows the need.
- A query log: `dedensd` logs no query. TelltaleDNS, as Unbound, Knot and CoreDNS, writes dnstap: client and
  forwarder messages over Frame Streams to a Unix socket or TCP, one query in `sample_every`, copied into a bounded
  queue that drops the copy when full (`crates/telltale/src/dnstap.rs`). Options: dnstap, or JSON lines through
  `tracing`. Default: dnstap, a queue per thread and a writer thread; views per device stay product.
- Policy per client (a blocklist or upstream per network or device): D23's router by client CIDR would give it per
  address. A client id beyond the address, from the DoH path (`/dns-query/{id}`) or the TLS SNI's first label, as
  TelltaleDNS and NextDNS read it, has no place in the pipeline. Default: the router by CIDR first; ids when clients
  behind NAT or roaming need them. Groups and schedules stay product.
- PROXY protocol v2: the proxy D90 puts in front for rate limits over TCP, TLS, QUIC and HTTPS hides the client's
  address, so the access lists (D91), RRL (D113) and the client shares (D117) see the proxy's. TelltaleDNS requires
  v2 on each TCP stream of a listener marked for it (`crates/telltale-net/src/proxy.rs`). Default: the same, on TCP
  and TLS listeners; datagrams later.
- CPU of 3-core `forward` at a low rate (`docs/benchmarks.md`, "Where the time goes at the common rate"): on the
  VPS it spent 1.3 times Unbound's CPU (28.5 µs against 22.9) on the first pass from cold. The hits' gap was closed
  by D123; on the bench machine at 1 core the first pass costs 0.91 of Unbound's, adds 1.0 µs over a later pass
  against Unbound's 2.0, and answers alike (0.19 ms against 0.18), page faults 0.17% of the samples ("The first
  pass on the bench machine"). Left: 3 cores, which the bench machine's 4 cores cannot hold beside dnsperf and
  Knot. Default: measure it on a larger machine before any change.
- The upstream UDP pool's work for each datagram (D50): `receive` (`crates/dedens-net/src/udp.rs:148`) waits for
  readiness once a datagram, where a loop of `try_recv` until `WouldBlock` would take a burst on one wake; and a query
  is copied twice, the datagram into its waiter's inbox (`Waiting::deliver`, `udp.rs:228`) and the wire into the owned
  buffer a compio send takes (`UdpQuery::send`, `udp.rs:289`). Default: as is; drain on each wake, and hand the
  exchange's `Vec` to the send, when a profile of `forward` at a high rate (`docs/benchmarks.md`) shows them.
- A DoQ query parsed twice (D66): `breaks_doq` (`apps/dedensd/src/serve/quic.rs:268`) reads the header with
  `Query::read`, then `Pipeline::query` reads the same bytes again (`start`, `apps/dedensd/src/serve/mod.rs:742`).
  Default: as is, a few dozen bytes; pass the parsed `Query` on when `Pipeline::query` takes one for another listener.
- A mistake inside a stage is reported at the stage's line, not the field's (D44): `StageFile` is an internally
  tagged enum (`apps/dedensd/src/config/sources.rs:34`), which serde reads whole before its fields, so the location
  `serde-saphyr` gives is the stage's. Default: as is, the message names the field (``unknown field `hints` ``); read
  `type` first (a `Deserialize` of our own, or a struct for each type chosen by it) when configurations of many
  stages make the line the way to the mistake.

## Cache

- Glue refreshing glue (D193): an address pinned at glue rank is replaced by other glue of equal trust, which lives
  its own TTL, so a child zone's server can keep `ns.x.`'s address alive through referrals to a sub-zone naming it
  (Unbound the same: only NS is clamped at equal trust). Bound A/AAAA glue over unexpired glue too, or let the
  scrubber (step 05) drop glue for names outside the referral's child. Default: as is, until step 14's ghost-domain
  tests (plan/16-recursive) show it.
- Minimum TTL of secure answers (D124): `min_ttl` does not raise a `Checked::Secure` answer, as the cache cannot tell a
  TTL the validator lowered for the signatures' expiration (RFC 4035 §5.3.3) from a short one. Raising them needs the
  verdict to carry the expiration (`dedens-dnssec` `Verdict`, `denial`) so the cache may floor up to it. Default: as
  is, until a deployment's secure short-TTL names show in the upstream load.
- `MAX_ROTATIONS` (D116) was chosen on Zipf draws of equal-size entries, where every K from 1 gives the ratio of an
  unbounded eviction. Replay a real capture (a DITL or OARC trace, or a `dedensd` query log) through
  `crates/dedens-bench/examples/hit_ratio.rs --trace FILE --entries N` and change K only if the ratio moves.
  Default: 32, as is.
- A positive answer that loses an authority record to a 512-byte buffer gets TC set (`Response::serve`, as
  `Message::encode_truncated`, D10), while RFC 2181 §9 says TC is not for "merely because some extra information
  could have been included". Authority records of a positive answer (the NS set) are such information in most
  resolvers' reading. Default: as is (a client that sees TC retries over TCP, and gets all of it); change both
  `encode_truncated` and the cache's cut together if a resolver is shown to prefer a cut without TC.
- Persistence across restarts: a restart empties the cache. TelltaleDNS dumps it on shutdown and loads it on start,
  each entry aged by the downtime, a dump of other routes ignored (`crates/telltale-cache/src/persist.rs`). D43
  prefetches what is asked, D96 prewarms listed names. Default: none, a restart's misses costing one upstream
  question each; revisit if a restart is measured to hurt.
- Round-trip times per (address, zone) in the infra cache, as Unbound keys them (`services/cache/infra.c`), instead
  of per address (D194): one server could answer one zone slower than another (a zone loaded from elsewhere).
  Default: per address, until a server is measured so.
- The infra cache's `LAME_TTL` and `SERVER_TTL` (D194) are constants (its size is the recurse stage's
  `infra_cache_bytes`, D195); Unbound has an `infra-host-ttl` option. Default: constants, until a deployment needs
  another.

## Recursive resolver

- Authoritative servers answering their zone without AA: the scrubber makes every response without AA but a referral
  `Lame` (D192), where Unbound keeps it ranked lower. Default: as is; if a real capture (`testdata/recursion`) shows
  a zone's servers answering without AA, keep such answers ranked answer non-authoritative, as Unbound, RA clear.

## DNSSEC and experimental transports

- ODoQ (Oblivious DNS over QUIC): no RFC exists. Default: dropped; revisit when the IETF publishes one.
- Ed448 (algorithm 16, RFC 8080): `ring` has no Ed448. Default: unsupported, so a zone signed with it is
  insecure (RFC 6840 §5.2); a pure-Rust crate only if a signed zone in use needs it.
- SHA-1 switch: RFC 9905 §2 tells operators of validating resolvers to treat RSASHA1, RSASHA1-NSEC3-SHA1 and their
  DS records as unsupported (insecure), and implementations to keep validating them (D71 validates by default).
  Default: validated; a setting of the validator marking algorithms 5 and 7 unsupported, which
  needs a filter on the DS records and RRSIGs that `rrsig` does not have (D75 leaves it out).
- RFC 5011 beyond the root (D200): anchor files of other zones, and forward stages, which validate the
  upstream's answers, keep their anchors fixed. Default: root only, through the recurse stage; a tracker per
  anchored zone when a user names one.
- RFC 5011 on an idle server (D200): the root's keys are asked beside a client query, so a server that answers
  nothing follows nothing, and its first query after a long idle spell is validated with the old state (the
  download, refreshed meanwhile, replaces a state that signs nothing). Default: so, as priming (D195); a timer in
  the reload thread asking through a pipeline of its own if a user reports it.
- NTA end time (RFC 7646 §2.1 SHOULD): a negative trust anchor lasts as long as the `TrustAnchors` holding it
  (D72). Default: none, the caller drops it (`--insecure NAME`, `insecure:` in the configuration); an `until` with the
  clock passed in when `dedensd` keeps state across reloads.
- `+trace +validate` (D76 refuses it): validate each hop, a referral by `start_referral` and the answer by `start`,
  asking DS and DNSKEY of the servers the trace reached. Default: refused; `+validate @server` is the way to a verdict.
- Key cache, lock (D86, D92): one `Mutex` over two tables, which a hit takes too (it moves the entry in the LRU
  order). Default: as is; shards by name, or an `RwLock` with a lazier LRU, when `dedensd`'s load tests show the
  lock contended. The answer cache's read lock failed to scale (D137): a reader still writes the lock word, so an
  `RwLock` here would gain little beside shards.
- Singleflight (D86): the validator's questions in flight are shared, but each query still verifies what it
  learns, and the client's own question is each query's. A query walking a zone another walks verifies the zone
  again. Default: as is; a `Next::Wait` (the validator asks the caller to park on a zone another validation
  settles), or coalescing the client's question of a forwarder that has no cache stage, when a load test shows the
  duplicate checks or upstream traffic costing. Coalescing identical client questions of any forwarder (RFC 5452 §5):
  a per-thread map by cache key, with dnsperf numbers.
- ODoH suites other than RFC 9230 §9's (X25519, HKDF-SHA256, AES-128-GCM) (D78): P-256, P-384, HKDF-SHA384,
  AES-256-GCM, ChaCha20-Poly1305. Default: skipped in the configs a target publishes; add one when a target in use
  asks for it.
- ODoH target keys (D78, D79): `dedensd` serves one key, from `odoh.key` or made at start. Default: replaced by hand
  with a restart; several keys served at once (the configurations list them, a client picks the first) and rotation
  with an overlap, when a daemon holds state.
- ODoH proxy connections (D94): a target name's first global address is tried alone, and a pool slot is kept for each
  address a listed name ever resolved to. Default: one address, no fallback to the next or to IPv6 or IPv4 (a host
  without the one family fails with `connection_timeout`); several addresses tried in turn (RFC 8305), and slots
  dropped with their idle connection, when a target in use needs it or a rotating name grows the pool.
- Trust per hop in the CLI (D79, D94): `--tls-ca` and `--tls-insecure` apply to the proxy and the target alike, so
  `dedens +odoh-proxy=https://PROXY @https://TARGET` against a proxy with a private certificate needs the target's
  configurations pinned (`+odoh-config`) or a CA that signs both. `dedensd`'s `upstream_ca` does the same for a
  stage's `odoh_proxy` and its targets (D185), with no pinning. Default: one trust for all; a `--tls-ca` for the
  proxy only (or one `+odoh-proxy` option carrying it) when a deployment with a private proxy needs the target's
  configurations fetched.
- ODoH configurations discovery (D79): fetched from `/.well-known/odohconfigs` of the target, straight to it, so the
  target sees the client's address, and the query that follows may be linked to it by timing; `dedens` keeps them an
  hour at least and warns when the target forbids keeping them, but a one-shot `dedens` fetches each run:
  `+odoh-config=FILE` is its way out. `dedensd` as a client (D185) fetches on the first query of each thread and
  then at most once an hour a thread, with no pinned file. Alternatives: through the proxy (needs a proxy that
  relays GET), from the target's SVCB record (RFC 9460; the ODoH SVCB parameters are not in an RFC), a fetch at a
  random time apart from the query (a timer task for each thread of `dedensd`). Default: well-known, direct.
- ODoH target limits (D117): a target sees the proxy's address, not the client's (D91), so every client of a proxy
  spends one network budget. Default: raised by the operator who fronts the target with a busy proxy, or the proxy in
  `rrl.exempt`; a per-client budget carried in the request, if proxies ever authenticate their clients. Open too: a
  per-connection limit, a connection opened for each request being as cheap for the client as a request on one; and
  the QUIC and TLS handshakes of each connection, which no budget bounds before the request.
- ODoH proxy URI templates (D79): RFC 9230 §4.1 gives the proxy as a URI Template (RFC 6570) with `targethost` and
  `targetpath` variables; `+odoh-proxy` and a forward stage's `odoh_proxy` (D185) take a plain URI and append the two
  as a query. Default: plain URIs only,
  one that already holds the variables is refused; the two simple expansions when a proxy in use needs one.
- ODoH over HTTP/2 (D79): `odoh-relay.edgecompute.app` speaks HTTP/3, but it refuses one target (403 for
  `doh.tiarap.org`) and other public proxies may speak HTTP/2 only. Default: HTTP/3 only (D83), for `dedens` and
  `dedensd`'s `odoh_proxy` (D185); HTTP/2 (D62) when a proxy in use needs it.
- A mix of NSEC and NSEC3 records in one response (D74 uses the NSEC3 and ignores the NSEC; RFC 5155 §8.2 does not say).
  Default: as D74; bogus if a zone shows it.
- CoAP (D80): non-confirmable requests by the client (RFC 7252 §4.3) and server-side Block1 reassembly (a DoC query
  fits one datagram, so a server needs neither). Default: not built until DoC meets a server that needs them.
- DoC (D81): the proxy parts of RFC 9953, §9.2 redirects (a 3.xx or 5.03 with Location-*) and §9.3 hop limit
  (RFC 8768), are ignored by the client and the server. Default: not built until DoC meets a CoAP proxy to forward to.
- DoC (D81): DTLS (`coaps://`, RFC 9953 §6) and OSCORE (§5.2), needing a CoAP-level security stack. Default: not
  built until a deployment asks for an encrypted DoC; the unprotected listener warns at start.
- DoC (D81): a `coap://` upstream of the `forward` stage, GET with `?dns=` (RFC 9953 does not define it).
  Default: not built.
- DoC (D95): the discovery of a server by SVCB `docpath` (RFC 9953 §3.2), which needs CoAP over TLS or DTLS
  (the SVCB ALPN says which), and a client that follows `+doc-discover` on its own (a list from an untrusted source
  may not be used, §6). Default: not built; `+doc-discover` is asked for, one server at a time.
- Aggressive use of the response cache for denial (RFC 8198; the recursive resolver's RRset cache does it, D199). Default:
  not in the response cache.
- Negative answers of the validator's own questions (a DS's NODATA, a DNSKEY's NXDOMAIN) in the recursive resolver's
  cache, and the positive answer synthesised from a cached wildcard (RFC 8198 §5.1). Default: neither (D199).
- Key tag signalling (RFC 8145) and the trust anchor sentinel (RFC 8509). Default: not sent.
- Clock skew when checking signature windows (RFC 4035 §5.3.1). Default: none, the clock as given, with the
  window's edges inclusive; an option when a deployment shows it.
- Validating forwarder (D77): the BAD-cache threshold of RFC 4035 §4.7 (answer from the bad cache only after N
  failures). Default: none, a bogus verdict is cached at once for 60 s, as Unbound does.
- Validating forwarder (D77): an EDE on an answer cached as insecure (the stored bytes carry no OPT), and the text of
  an EDE (the reply's OPT holds the code only). Default: neither; the code is on a bogus or indeterminate SERVFAIL.
- Validating forwarder (D77): Bogus and indeterminate counts are per query, not per zone; no `trust_anchors` reload
  without a configuration reload. Default: none.
- Validating forwarder (D77): the cost of a query upstream. A bogus answer Response::build refuses to cache (a NODATA
  without SOA, TTL 0) is validated again on each query; up to 64 questions hold one upstream slot until a verdict;
  no deadline per query; the dead server is skipped for one query only. Default: as is; a per-query deadline if a
  deployment shows the need.
- Validating forwarder (D77, D117): the global allowance, scaled by the serving threads, has no knob in the
  configuration (`Allowance::serving`; `client_share` is the network's), and a unit weighs the same for every
  algorithm (a P-384 check takes 12 times a P-256 one). Default: by the threads; `dnssec_allowance:` keys when a
  deployment hits the default, units weighted by algorithm when one signs with P-384 to burn the bucket's CPU.
- Validating forwarder (D117): a network's share does not reserve units for warm validations (2 units), so an
  attacker's cold validations from the same network shed that network's other unproven queries; and spoofed UDP
  sources can drain the share of a network they do not hold (proven clients have their own), or spread over networks
  to drain the global allowance. Default: none; a reserve for warm validations, if a deployment shows the need.
- Validating forwarder (D77): an upstream SERVFAIL or REFUSED for the client's question, and a held failure, reply a
  bare SERVFAIL, with no EDE 22 (No Reachable Authority) or 23 (Network Error). Default: bare.

## Recursive resolver

- Root hints: the recurse stage primes from the bundled hints (D126, D195) unless `root_hints` names a file (D201); D128 refreshes the TLD list and the
  root's trust anchors into `state_dir`, not `named.root`. A root server renumbered after a release is asked until
  priming learns its new address from the others. Default: fetch IANA's `named.root` with the TLD list (D128),
  read it at start, the bundled copy as fallback.
- Prefetch and stale data with a recurse stage (D195): the cache stage's refresh (D43) and `prewarm` (D96) find
  no forward stage, so the cache only replies, and an expired answer waits for the resolution. Default: a resolution
  with the refresh's purpose, after negative caching (recursive step 12).
- A delegation from the cache or the TLD hints whose servers all fail ends the resolution
  (`crates/dedens-resolver/src/resolution/mod.rs`, `Resolution::ask`); Unbound goes up instead when the delegation
  point is useless (`iterator/iterator.c` `iter_dp_is_useless`, then the parent side or the root). Default: once from
  the root hints, within the same `Limits` (D191), in `Resolution::ask` (the recurse stage, D195, left it as is).
- A wildcard expansion in the `RRset` cache (D197): the cache keeps the answer's RRsets, not the denial proving the
  expansion, so with a validator `Resolution::begin` takes no expansion not judged insecure from the cache and asks
  the authorities each time: a wildcard name costs a resolution per query. Default: keep the proof with the
  expansion when negative caching keeps denials (recursive step 12), and serve both from the cache.
- A server whose queries moved to TCP time out there (D197's `Reply::TcpTimeout`): the server is not backed off,
  its time over UDP being fine, so each truncated answer from it waits `TCP_TIMEOUT` (3 s) on a TCP slot again,
  up to `TCP_PER_SERVER` (4) of the 32 (`crates/dedens-net/src/authoritative.rs`). Unbound leaves it so too
  (`serviced_tcp_callback`). Default: as is; give such a server fewer TCP slots for a while (one, its timeout's
  time) if a deployment sees its TCP pool held by one.
- ANY over TCP with a recurse stage: answered NOTIMP, a meta type the resolution does not ask (D195); RFC 8482 §4
  asks for a minimal answer instead: one RRset of the name (§4.1) or a synthesized HINFO (§4.2). Over UDP it is
  truncated, as the forward stage's. Default: the cached RRsets of the name if any, else resolve its A and answer
  that, as §4.1 allows.
- The CPU of a miss (D201): on the bench machine (`docs/benchmarks.md` "On the bench machine" and "The cuts of
  2026-12-05"), `recurse` at the common rate costs `dedensd` 67.5 µs a query against Unbound's 45.1 at 1 core (the
  A/A run: +27% to +48%), half of the gap user time (19.5 against 8.3 µs), half system (48.1 against 36.8). The
  allocator is 15% of the user samples, ~76 allocations a miss with none above 7% of them, and `memcpy` 8%: an
  allocation cut is under the A/B's noise (1% of user instructions, 4% of the CPU), and two of the three cuts tried
  were kept. Left, in the kernel: a fresh socket a query through `io_uring` (`socket`, `bind`, 3.1% of the samples
  SELinux's check of the random port, `connect`, `getsockname`, `close`: about 13 µs) and the `io_uring_enter` of
  each send (24 µs with the sends and receives); in user space, nothing above 6% of a miss: `Resolution::take` 3.8
  µs, `begin` 2.1, the cache stage's store of the reply 1.4 (its encode, the slab growing by an eighth), the timers
  and the executor's polls 1.3. Default: as is; next, the UDP sockets of the recurse transport on plain syscalls,
  measured against `io_uring` by the same A/B.
- `recurse-dnssec` of `dedensd` has no valid saturation run (D201, D77): the resolver now reaches the validation
  allowance before the loader's rate, and SERVFAIL past it voids the run (3 400 to 27 300 of a run's answers at 1
  core on the VPS; on the bench machine, 2026-12-05, every run at 1 and 2 cores; Unbound's runs are valid). Default: report the common-rate row, as now; the harness could ramp up the rate
  until the first SERVFAIL, so that the number is the rate below the allowance.
- A bench of TelltaleDNS's recursion (D201): its `recursive://` upstream has the 13 root addresses built in
  (`telltale-recursor`), so no root of ours. Default: not measured; measured when it takes root hints, or by a
  patched build (a fork, not its tag).
- Equal caches in `recurse` (D201): `dedensd`'s default RRset cache is 128 MiB, Unbound's 4 MiB (message cache 4
  MiB too), so a million unique names fill one and not the other (128 and 20 MiB loaded at 3 cores); `dedensd-8mib`
  runs both small, as shipped is the default. Default: report both, as D183 reports `dedensd-8mib`.
- A host without IPv6 (D190, D199): each IPv6 address of a server still costs one of `Limits::queries` and
  `Limits::servers` per back-off period (the UDP bind fails at once, no wait, EAFNOSUPPORT or EADDRNOTAVAIL, in
  `crates/dedens-net/src/authoritative.rs` `open`). Unbound skips IPv6 targets altogether with `do-ip6: no`
  (`iterator/iterator.c`, `ie->supports_ipv6`). Default: as is; a process-wide "no IPv6" latch set on the first
  EAFNOSUPPORT (the resolution then draws no IPv6 address), or a `do_ipv6`-like setting of the recurse stage, if a
  deployment sees queries or server slots spent on IPv6 addresses.

## Authoritative answers

- SVCB and HTTPS records of in-zone NS, MX and SRV targets in the additional section (RFC 9460 §4; Knot adds them,
  `internet.c` `solve_additional`): D206 adds A and AAAA only. Default: add them with the step that
  takes the zone's SVCB data into answers (RFC 9460 §4.1 AliasMode targets), not before.
- A chain of more than `MAX_CHAIN` (11) links ends in `End::Open` with AA and the links so far; Knot stops at 5, NSD
  at 18. Default: keep 11 until a client of `dedensd` that is not ours refuses one.
- Addresses below a DNAME owner in the additional section of an answer (D206): Knot adds them, dedens does not (RFC
  6672 §2.4: the data there is occluded, and the zone's own answers redirect it). Glue below a delegation is added, as
  Knot (the root zone's `. NS` priming answer carries the root servers' addresses, below `net.`). Default: none;
  alternative: Knot's, if a client needs them.
- A wildcard that is a delegation (`*.a NS ns.x.`, D206): dedens refers, as Knot; RFC 4592 §4.2 leaves a wildcard
  owning NS undefined (§4.2.1's discarded notions include treating it as data). Default: refer; alternative: answer
  NS data as for any type.
- An NSEC3 owner deeper than one label below the apex (D206): RFC 5155 §3 and §7.1 put the hash as a single label
  under the zone name, and the load warns (`WarningKind::Nsec3Owner`) of any other. Knot keeps every NSEC3 record in
  a tree of its own, whatever the owner; dedens marks only the node that holds them, so an empty non-terminal that
  exists only for a deeper owner (`<hash>.a.b.` makes `a.b.`) answers NODATA, and Knot, which has no such name,
  NXDOMAIN with another closest encloser (in the root zone, `<hash>.*.a.*.*.` makes the empty non-terminal `*.`
  synthesise for any name). The fuzz of the review found them only in zones with such owners; no client can cause
  it. Default: the warning. Alternative: in the builder's reverse pass, mark proof-only every node whose own records
  are only NSEC3 (or none) and whose subtree is all proof-only, with the index of its nearest real ancestor, as
  `Occluded { cut }` does, so that `locate` stays at two bisections with one index hop.
- `Zone::apply` rehashes the whole NSEC3 zone (D209): it builds the zone again, so a one-record IXFR pays each
  name's two hashes of the `Links`, names × 2 × (1 + iterations) SHA-1 blocks (`apply_nsec3` in
  `docs/benchmarks.md`: 134 ms for 100 000 names at 0 iterations, some 2.2 s more for 1 000 000 names at 12). NSD
  prehashes each name too (`nsec3.c`, `hash` and `hash_wc`) but updates the chain as a change touches it. Default:
  rebuild, the load bounded by `Limits::nsec3_iterations` (150). Alternative: incremental `Links`, keeping those of the
  nodes whose neighbours in the chain a change leaves alone; worth it when a secondary of a large NSEC3 zone
  follows an IXFR stream.
- A NODATA of an empty non-terminal made only by opt-out delegations is not accepted by `dedens-dnssec` (D74, D209):
  `e.example. A` in RFC 5155 Appendix A's zone with an unsigned `d.e.example. NS` (in the opt-out span, so
  `e.example.` has no NSEC3) gets NOERROR with the closest provable encloser's record and the opt-out record covering
  the next closer name `e.example.` (RFC 5155 §7.2.3, §7.2.4: NSD's answer, `nsec3.c`), and `denial::prove` answers
  `Unproven::WildcardNotDenied`: it wants the wildcard's cover too. Unbound (`val_nsec3.c`, Case 5 of
  `nsec3_prove_nodata`) takes a next closer cover with the opt-out flag as an insecure NODATA without proof of the
  wildcard (RFC 5155 §9.2: the name may be an unsigned delegation). `tests/signed.rs` pins what the validator says
  today. Default: leave the validator, so a resolver of dedens treats such an answer from an opt-out zone as bogus
  where Unbound calls it insecure. Alternative: accept it in `denial::nsec3`, as `Proof::opt_out`, an insecure NODATA.
- Recursion from the zone's cut (D208), BIND's way: a client that asks for recursion and may have it, for a name
  below a delegation of a zone `dedensd` serves, gets the referral (no AA) today, as Knot and NSD answer it. BIND
  starts the resolver from the zone's NS and glue and answers the resolved data, so that such a client gets an
  answer where the zone delegates to servers it can reach. The same start would let an answer that ends in a CNAME
  out of the zone (`End::Open`, which D208 answers with the chain so far, AA and RA set, whose target the client
  asks for in a second query) continue into the resolver. The DS of a delegation, for a server of the child zone
  alone, is the same case: RFC 4035 §3.1.4.1 asks a server without recursion for the child's NODATA with its SOA
  (Knot, and D208), while BIND resolves the DS from the parent for a client that may recurse. Default: none, the
  referral, the partial chain and the child's NODATA; alternative: pass the question to the recursion stage with the
  zone's NS and glue as its starting servers (for the DS, with the parent's), once a user runs a resolver and zones
  in one `dedensd`.
- An `access` per authoritative stage (D208): the access lists are those of the server, applied to the names the
  zones pass on, and the zones answer every client. A server that serves a private zone to some networks and a
  public one to all cannot say so; a stage after another authoritative one is refused. Default: one `access`, the
  zones public; alternative: `access:` in the stage's settings, evaluated first for its zones.
- `$INCLUDE` confinement without a race (D208): the path is resolved and compared, then opened, two steps, so a
  link swapped between them in the zone's directory gets out. Only a user who writes in that directory can, and
  that user already writes the zone. Linux's `openat2` with `RESOLVE_BENEATH` does both in one step. Default: the
  two steps; alternative: `openat2` on Linux, the two steps elsewhere, with `rustix` or `nix`.
- The room `Answer::fill` leaves a reply (D206, D208): `Client::zone` gives it the client's limit whole, and the
  header, the question, the OPT record, the cookie, the EDE and the padding come out of the buffer after the
  addresses were collected, so a large additional section is collected a little past what fits. The encoder is
  exact (`Glue::encode` drops whole `RRset`s, TC when required glue goes), so the cost is the records built and
  dropped, bounded by the limit. Default: as is; alternative: `limit` less those sizes, which `Glue::encode`'s
  `limit` check (the buffer at most the `limit` of `fill`) would have to follow.
- Settings per secondary zone (D215): the timer clamps and `transfer::Limits` are the same for every zone, D210's
  limits letting a primary's transfer hold some 16 GB at 2^24 records, so some 128 GB over the 8 at once. Default:
  none until a user asks; alternative: Knot's `refresh-min-interval` and friends, and a records or bytes cap,
  under `secondary:`.
- Signed queries past the zones (D211): a signed request for a name no zone holds is REFUSED, EDE 20, signed. The
  cache, forward and recurse stages answer later, from upstream, outside `Pipeline::query`, where the request's key
  and MAC are gone, and a forwarder would have to pass the TSIG on unchanged (RFC 8945 §5.5). Default: refused;
  alternative: carry the verified key with the parked query and sign the stage's reply, once a user signs queries
  to a server that also resolves.
- What the CLI's transfers (D212, step 10) leave out. UPDATE (RFC 2136) from the CLI: `dedens` has no way to send one;
  default: none, `knsupdate` does it. Streaming output: a transfer is kept whole before it is printed, so the cap is
  2^21 records (about 2 GB), and the human format aligns columns over the whole zone; alternative: print each message
  as it arrives for `--short`, JSON lines. BIND's key files (`Kname.+163+id.key`, `key "name" { ... };`) and
  kdig's `+tsig` (the TSIG record in the output): default: `-y`/`-k` in kdig's one-line format only. XoT (RFC 9103,
  a transfer over TLS) and `+onesoa`: default: refused as usage errors.
- XoT over TLS 1.2 (D214): RFC 9103 §7.2 says XoT MUST use TLS 1.3 only, and the DoT listener takes TLS 1.2 too
  (D66, `crates/dedens-net/src/tls.rs` `acceptor`); compio-tls's `TlsStream` tells the ALPN agreed, not the
  version, so a transfer over TLS 1.2 is served. Knot's and NSD's TLS are 1.3 only (`knot_tls_priority`,
  `src/libknot/quic/tls_common.c`; `server_tls_ctx_create`, NSD's `server.c`). Default: DoT TLS 1.3 only, for every
  client, as Knot and NSD; alternative: accept with `rustls` directly and refuse a transfer over 1.2 with EDE 21.
- The history of a zone across restarts (D214, D216): IXFR is answered from changesets kept in memory since the
  start, so a secondary's first refresh after a restart gets the zone whole, but for a primary whose zone was
  updated: D216 writes each update's changeset to D207's journal, which its load reads back. Open: the same for a
  reload's changeset of a zone no one updates. Default: in memory, as now; alternative: journal them as D216 does.
- The IXFR history of secondary zones (D214, D215): a secondary zone is transferred out by AXFR, and an IXFR of it gets
  the zone whole, as `dedensd` records no changeset for it: D215's refresh applies the primary's IXFR to the zone and
  rebuilds it (`Held`), journaling the changesets for its own restarts (D207), but never feeds the `History` of the
  stage (D214). A secondary that has secondaries of its own, a chain, transfers the whole zone at each serial.
  Default: AXFR only; alternative: the refresh hands the changesets it applied to the stage's `History` (`History::with`), as a reload does for a file zone, so a downstream secondary follows by IXFR.
- A transfer out's time bound reached by no test (D214): `TRANSFER_TIME`, 120 minutes, cuts a reader slow enough
  to never hold a write past `TCP_WRITE` (10 s). The root zone, the largest captured, is some 20 writes of 64 KiB,
  under 4 minutes at 10 s each; 120 minutes takes some 720, a zone of 45 MB. The simulator's flood (D204's
  attack bounds) reaches `TCP_WRITE` and the transfers at once only. Default: the deadline a field of the
  thread, which the simulator sets short, so that a slow reader of the root zone is cut by it; alternative: a
  unit test of `send` past its deadline, the 120 minutes still untested.
- Two attack bounds of the authoritative stage reached by no hostile test (D204's table, step 18): a
  random-subdomain flood of a zone (D113, D117) and the cost of an NSEC3 denial (D209). A zone's answer sets off no
  upstream work, so no D117 budget counts it and the flood costs the query's own work, each name a denial with its
  hashes (the chain is indexed once at load and a lookup is a binary search, `denial.rs`: the cost grows as the log
  of the chain, which no test measures); RRL (D113) bounds what a client is sent. Default: the rate limit alone, as
  now, and the cost left to `benches/server.rs` `authoritative`; alternative: a bench of denials over a chain of
  10^2, 10^4 and 10^6 NSEC3 records that fails if the time per query grows past a log factor, and a simulator
  scenario of a thousand random names from one network against the rate limit.
- Kubernetes names past the spec (D221): CoreDNS also answers `<hostname>.<svc>.<ns>.svc.<zone>` and its PTR for
  the endpoints of a ClusterIP Service, SRV at `<svc>.<ns>.svc.<zone>` with every port, and port labels without
  `_` (`plugin/kubernetes` `kubernetes.go` `findServices`, `parse.go`, `reverse.go`); a workload moved from CoreDNS
  may ask for them. Default: the spec's records alone, until a captured client needs one.
- Pod names past D224: CoreDNS answers the pod's address for a name one or two labels below `<addr>.<ns>.pod.<zone>`
  (`parse.go` reads an endpoint, or a port and protocol) and SRV, port 0, at a pod name (`backend_lookup.go`
  `SRV`); a workload moved from CoreDNS may ask for them. Default: NXDOMAIN and NODATA, until a captured client
  needs one.
- ExternalName that is an address (D221, D223): `ServiceKind::ExternalAddress` publishes nothing, as CoreDNS does for
  a `Service` whose `externalName` parses as an address; the API accepts it. Default: nothing, until step 10's
  captures say a client reads it.
- Sloppy `clusterIP` text (D223): the API accepts `010.0.0.1` and an IPv4-mapped address in `clusterIP(s)` before
  Kubernetes 1.36; dedens refuses the Service. CoreDNS reads a `clusterIP` with Go's `net.ParseIP` when it publishes
  (`plugin/backend_lookup.go`, `plugin/kubernetes/ns.go`): not the leading zeros (Go 1.17+), the mapped form as
  IPv4. Default: refused, counted; alternative: read as Go does if a cluster of 1.35 turns out to hold them. The
  slice half is
  settled: CoreDNS reads a slice's addresses with `netip.ParseAddr` and keeps those whose `Is4`/`Is6` is the slice's
  `addressType` (`object/endpoint.go:125-133`), which refuses `010.0.0.1` and skips the mapped form in an `IPv4`
  slice, as dedens drops them.
- Kubernetes: watches per namespace (D226, D228): the client lists and watches the whole cluster (`Api::all`) and
  `namespaces` filters what the zone holds, so the ClusterRole is cluster-wide and a namespaced Role is refused at
  the first list. A cluster that grants one team a Role only cannot run `dedensd` for its namespaces. Default: not
  built; the alternative is `Api::namespaced` per name in `namespaces` (a list and a watch of each resource per
  namespace) when asked.
- The image of the Kubernetes manifests (D228): `deploy/kubernetes/deployment.yaml` names `ghcr.io/spnngl/dedensd`
  with no tag, as the only tag, v0.1.0, predates the `kubernetes` source and the release workflow publishes `vX.Y.Z`
  tags alone. Default: the first release with the source sets the tag in the manifests and the README; until then
  `kustomize edit set image`.
- Kubernetes change lag (D225, D230): a change reaches `dedensd`'s answers in 0.36 s at 10 000 Services and 1.5 s at
  50 000 on the bench machine, CoreDNS's in 19 ms, as each version is a full build of the zone. Default: keep the
  full build (D225's debounce bounds the rate); an incremental build when a cluster's churn asks for it, with a
  `just bench-kubernetes` row to show it.

## Later

- RAPx on dedens-proto (D187): 0.7.75 stops with an internal compiler error (`item_name: no name for DefPath`,
  a closure of `Iterator::map`, from `rapx::def_ids::other_api::is_align_offset`): `tcx.item_name` is called on
  items without a name since RAPx 0.7.72 (also `is_box_new`, `is_nonnull_dangling`), so `just rapx` and `rapx.yml`
  fail. `tcx.opt_item_name` there passes it (tried on a local build), and the analysis of dedens-proto then runs
  past 25 minutes, as 0.7.71's did past `rapx.yml`'s 90 (runs of 2026-11-16 and 2026-11-17 cancelled). Default:
  the fix sent upstream and `rapx_version` raised to its release; then find the function the analysis loops on.
- DoH servers where HTTP/3 does not answer (21 of the 44 URLs of `providers.yaml`, November 2026): 19 do not
  advertise `h3`; the two of UncensoredDNS do, but the QUIC handshake stalls after their first flight. They sit
  under `https_h2`, parsed but not asked, until HTTP/2 (D62). Default: find whether our client or their
  server is at fault for UncensoredDNS.
- Upstream DoH servers by host name (`servers: ["https://dns.quad9.net/dns-query"]`): D65 takes an address only, so
  `https://IP[:PORT][/PATH][#NAME]` is what `dedensd` reads (D84). Default: a host name resolved at start and on
  reload by the system resolver, the first address kept, once `dedensd` has a way to refresh it.
- `dedensd`'s `https://` listener serves any `Host` or `:authority` on its path. Default: serve any.
- `dedens -f` aborts the whole run when one server's host name does not resolve (`failed to lookup address
  information`, macOS for `doh.dns.sb`, a CNAME chain), where one query should fail alone. Default: resolve per
  query, as the exchange errors are.

- QUIC connections sharing the client's one UDP socket per address family (`crates/dedens-net/src/quic.rs`):
  over IPv6, two at once to NextDNS (`2a07:a8c0::`, `2a07:a8c1::`) or to Control D (`2606:1a40::11` under two
  names) often time out, one per process never does; IPv4 does not show it. Default: find whether the servers'
  load balancers or quinn cause it before giving each connection its own socket.
- Renewing the pooled upstream UDP sockets (D50) now and then, for the port entropy of RFC 5452 §9.2 against
  an attacker who learned a kept port, or a port per query as the authoritative mode draws (D190). Default: keep
  the sockets for forwarders, relying on cookies (RFC 7873) and `0x20` (D184).
- QUIC datagram without control data (D89): `compio-io`'s `CMsgIter::new` panics on an empty control buffer, which
  macOS gives for a datagram queued before the socket options were set. Default: as is (`serving` waits for the
  endpoints); an upstream fix (accept an empty buffer), then drop the note.
- Blocking by answer address: an answer holding an address in a listed network (a blocklist of IPs, as HAProxy's
  `ip` match) becomes REFUSED or NXDOMAIN. Client lists are D91, with the longest-prefix tree to reuse. Default:
  none; the blocklist stage judges names only. Rebinding protection first if any: TelltaleDNS refuses private,
  loopback and link-local addresses in answers for public names (`AnswerFilter`,
  `crates/telltale-policy/src/clients.rs`).
- Steering each datagram to the socket of the CPU that received it: `SO_INCOMING_CPU` on each thread's socket
  (the kernel's `SO_REUSEPORT` choice prefers it: `reuseport_select_sock_by_hash`) and threads pinned to their CPUs, or a
  `SO_REUSEPORT_CBPF` program. Default: wait for a benchmark between two machines; on loopback the sender's
  CPU handles the packet, so `just bench-dnsperf` cannot show it.
- Counters shared by all threads (`metrics` atomics) once an exporter is installed: every thread writes the same
  cache lines. Default: per-thread counters summed by the exporter, measured with it.
- Changing a blocklist or hosts list while running, without a reload (HAProxy's `add map`, `del map`), through
  a control socket. Default: with the metrics exporter's HTTP endpoint, or a socket of its own.
- Replies from a wildcard UDP listener leave from the address the query came to (`IP_PKTINFO`). Default: add
  when a multihomed deployment needs it.
- An AF_XDP UDP listener (eBPF steering datagrams into our memory, past the kernel's network stack, as Knot DNS
  does): we would build IP and UDP headers ourselves; it needs root and per-NIC setup, does no TCP, and cannot
  be measured on loopback. Default: a later optional listener mode, benchmarked between two machines.
- Cache lock contention: one mutex per shard, and DNS traffic concentrates on few names (8 threads on one
  name: 364 ns a hit, against about 100 ns on one thread). A read lock with a hit writing two atomics did not
  help (D137: inside the spread on two machines; the reader still writes the lock word). Default: as is; per-core
  copies of hot entries, or a read path that writes no shared line (an epoch or a seqlock), when `dedensd`'s load
  shows the shard lock waited on.
- Cache shards from `threads` (D137): `Config::shards` is 64 whatever the core count; `quick_cache` takes 4 a
  CPU. Default: 64 until `hit_spread` on 16 or more cores shows locks waited on; then a default from `threads`,
  rounded to a power of two.
- An encoder that also returns the TTL offsets it wrote, so `Response::build` skips its `ttl_offsets` pass
  over the response bytes. Default: add it when that pass shows in a profile of the server.
- SIMD base64 and hex for DNSSEC keys and signatures in zone text (`text/encoding.rs` decodes a byte at a time
  through a table): `core::arch` per CPU, since `std::simd` is nightly-only. Default: when a
  profile shows zone-text decoding, bench the `base64-simd` crate and our table against a signed zone; `unsafe` only if
  it wins.
- `RecordType` constants for MAILA and MAILB (TKEY and TSIG came with D205): the cache tests and its meta-type
  check use the raw numbers. Default: add them when a stage needs them.
- A second OPT from `Edns::append` (D21): it writes after `buf[..len]` without reading it, so bytes that already hold an
  OPT get two, which RFC 6891 §6.1.1 forbids. Its caller (`crates/dedens-server/src/reply.rs:247`) keeps the rule by
  hand: the bytes come from `Message::to_vec_without_edns` (`crates/dedens-cache/src/response.rs:184`). Default: as is,
  documented; a type for bytes without OPT (returned by `to_vec_without_edns`, taken by `append`) when a third place
  needs one.
- `Header::rcode` (`crates/dedens-proto/src/header.rs:164`) is a `Rcode` of 16 bits for the header's four, and
  `opcode` an `Opcode` of 8: a value above 15 can be set and is refused on encoding (`EncodeError::RcodeOutOfRange`,
  `OpcodeOutOfRange`). Default: as is, `Message::set_rcode` being the way in; a 4-bit type for each field with the next
  change to `Header`, so that no such header exists.
- EDNS option data past 65535 bytes (`EdnsOption::Nsid` and `ExtendedError::text`, `crates/dedens-proto/src/edns/mod.rs:80`,
  `:90`): `UnknownOption::new` refuses it, but these are built by hand and fail in `encode` with
  `EncodeError::BufferFull`, as a message too large does. Default: as is; constructors that check, as
  `UnknownOption::new`, with the next change to `EdnsOption`.
- What to build after DoH over HTTP/3 (D83), DNSSEC validation (D77), ODoH (D79) and DoC (D81): prewarm (names from
  the configuration kept in the cache), DNSCrypt (client, server, Anonymized DNSCrypt client, PQDNSCrypt; the relay
  role later), kubernetes stage, roots (root and TLD hints bundled, the TLD list and root anchors refreshed, the
  anchors checked by their signature, special-use and nonexistent TLDs answered locally, TLD and domain lookups over
  RDAP), recursive resolver (with an RRset cache, priming per RFC 8109, BCP 123 behaviour per RFC 4697, TLD hints),
  authoritative (zones, AXFR/IXFR, NOTIFY, UPDATE, TSIG, RFC 2182). Default: in that order; the error reporting option
  (RFC 9567) with the server, and DoH over HTTP/2 once compio releases tokio's I/O traits (D62).
- Zone files held by the resolver: the root's (`root.zone`, RFC 8806, Unbound's `auth-zone`) or TLDs' (generic ones
  through ICANN's CZDS: an account, each registry's approval, daily copies, no redistribution; `.com` alone about
  160 million domains). Default: none; the root and TLD hints of `named.root` and `tlds.json` save the root query,
  and the cache saves the TLD ones.
- Special-use names below the TLDs (IANA's Special-Use Domain Names registry: `home.arpa` per RFC 8375,
  `resolver.arpa` per RFC 9462, the locally served zones of RFC 6303): `tlds.json` lists TLDs only. Default: with
  the recursive resolver, which must not send them upstream.
- One socket for `dnscrypt://` and another listener (D99): a `dnscrypt://` address on the port of an `https://` (UDP) or
  plain one is refused at the config, as the draft's "Client Queries Over UDP" lets a resolver share a port with
  QUIC or plain DNS only by telling the packets apart (the client magic, the QUIC header, a DNS message), which the
  listeners cannot do with a socket each. Default: refused; a shared socket when a deployment needs `:443` for both.
- The DNSCrypt signing key beside query processing (D99, the draft's "Key Management" advises a signing key kept
  apart): `dedensd` holds the provider seed in the process that serves queries, read once at start. Default: the
  key file, 0600; a separate signer that certifies the short-term keys, with the rotation, when a deployment asks.
- PQDNSCrypt ticket keys across a `dedensd` restart (D101): the ticket key is random and kept in memory, so a restart
  ends every ticket and each client falls back to a full query after one lost query. Default: as is; a key file
  or a derivation from the provider seed when a deployment's restarts or its decapsulation cost ask for it.
- The PQDNSCrypt decapsulation budgets as settings (D101): a client network 250 a second (500 at once) and all clients 2500
  (5000) are constants of `dedensd`, one unit a decapsulation. Default: as is; `dnscrypt.client_budget` and
  `dnscrypt.budget` as `odoh`'s (D117) when a deployment's clients or its cores ask for other numbers.
- Caching the expanded `X-Wing` key (D101): `x-wing` 0.1.1 keeps only the seed, so each decapsulation derives the ML-KEM key
  again, about half of the 101 µs. Default: as is, D101 rejecting a combiner of our own; raise it with the crate's
  maintainers, or take a cached form when a decapsulation's cost is what limits a deployment.
- Dropping a ticket on a network change in a long-lived `dedensd` forwarder (D101; the draft's "Resumption Considerations" says
  clients SHOULD, `dnscrypt-proxy` keeps a network epoch): `dedens` is one process with a fresh socket per query and a
  ticket that lives 600 seconds at most, so a ticket never outlives a network; the forwarder of `dedensd` (D100, D99) keeps
  its upstream's ticket across changes of its own route, which links its queries to one client for that time (they are
  one forwarder's anyway). Default: as is; an epoch that drops the tickets when the route or the source address changes.
- The resume secret of a renewed ticket (D101): a ticket issued on a resumed response derives its `resume-secret` from
  the resumed key (`TicketKeys::issue` with that context), so one stolen TK opens every ticket of the renewal chain
  after it, across rotations, where "Resumption Considerations" bounds the loss to the TK's tickets. The draft
  ("Issuing a Ticket") derives it from the `<shared-key>` of a query that carries a ciphertext and lets a resolver
  renew, without saying from what. Default: issue tickets on full queries only, so a chain starts over at each KEM.
- A malformed `PQDR` control field (D101): the client refuses the whole authenticated response
  (`ResponseError::Control`), where "PQ Query and Response Format" has the client remove the control block and forward
  the DNS response. Default: keep the response and drop the ticket.
- The floor of a resumed UDP query (D101): `QueryPadding::udp` takes the classical 68 bytes of overhead off its 256,
  so a resumed query (168 bytes of head) is padded past 256 bytes; the draft's vector (424 bytes) does the same. Default:
  as is, the vector rules; ask the draft's author.
- A DNSCrypt query whose plaintext is no DNS message (D99): the draft's "Resolver Responses Over UDP" says such a
  query MUST be ignored; `dedensd` hands the plaintext to the pipeline, which answers FORMERR to a header it cannot
  read. Default: drop it in `apps/dedensd/src/serve/dnscrypt.rs` when the header does not parse or has QR set.
- An Anonymized DNSCrypt relay in `dedensd` (the draft's "Forwarding and Validation"): an open relay forwards
  for anyone, so it needs an address and port policy and abuse limits. Default: after the client side.
- A `rewrite` plugin (renaming query names, exact or by suffix, as `CoreDNS`'s `rewrite name`, names in the
  response mapped back). Default: after the plugins that need no upstream step, as D54 plugins cannot yet
  touch an upstream exchange.
- A systemd-resolved replacement plugin for desktop Linux: the stub on 127.0.0.53, per-link servers and
  routing domains pushed over D-Bus `org.freedesktop.resolve1` by NetworkManager and systemd-networkd,
  `stub-resolv.conf`, `/etc/hosts`, the synthesized names (localhost, the hostname, `_gateway`). Default:
  study the interfaces it must keep (`src/resolve/` of systemd); its upstreams change at run time, as reload
  (D55) does not.
- Dynamic stage loading (D23): WASM or gRPC, as one stage type after a cache miss, or never. Against: Vector
  dropped its WASM transform; a Rust dylib needs an ABI workaround; gRPC costs milliseconds. Or a process speaking
  DNS over a Unix socket as an upstream, which TelltaleDNS starts and restarts itself
  (`crates/telltale-upstream/src/plugin.rs`): a `forward` server like any other.
- A small typed rule language for matchers (D23), beyond declarative matchers.
- crates.io publishing.
- Blocklist formats beyond names and hosts lines (D56: AdBlock syntax "later, with need"); TelltaleDNS reads AdBlock
  and regex lines too. A regex costs a match per query (TelltaleDNS compiles them into one `regex-automata` set);
  hagezi and OISD publish a names form beside the AdBlock one. Default: AdBlock's domain rules only (`||name^`
  blocked, `@@||name^` allowed, the rest skipped as unread downloaded lines) when a list a user needs has no names
  form; no regex.
- DNS64 (RFC 6147): AAAA made from the A answer for IPv6-only clients behind NAT64 (TelltaleDNS `dns64_for`,
  `crates/telltale/src/pipeline.rs`). It needs the upstream's answer, as the `rewrite` plugin does. Default: with
  that plugin.
- Upstreams through a SOCKS5 proxy (Tor), as TelltaleDNS (`crates/telltale-upstream/src/proxy.rs`). Default: none;
  ODoH (D79) and Anonymized DNSCrypt (D100) hide the client from the resolver without one.
- Deployment beyond the image (D151, D153: x86_64 and aarch64): TelltaleDNS also ships `linux/arm/v7`, a Helm chart
  and a compose file. Default: a compose example when asked; no Helm chart (the Kubernetes manifests are examples,
  D228); no 32-bit image, as no 32-bit target is tested.
- A fuzz target for `dedensd`'s configuration reader (`apps/dedensd/src/config/`), which needs the reader in a
  library crate. Default: move the reader to `dedens-server` with the next change to the configuration.
- Cross builds with the lld wrapper (D150): `lld-cc` calls the host `cc`, so a `--target` other than the host's
  needs `CARGO_TARGET_<TRIPLE>_LINKER` set to a cross `cc`. The musl targets build natively in Alpine instead (D151).
  Default: as is.
- The trust store of the image (D153): it carries Alpine's `ca-certificates` bundle, as of its build, so a CA the
  bundle drops stays trusted until the next release. Default: as is. Alternative: bundled roots (`webpki-roots`),
  which the host's own CAs (a corporate proxy) would not extend either.
- A user name defined outside `/etc/passwd` (D151): musl has no NSS, so `user: nobody` fails where it is defined in
  `nss-altfiles`, LDAP or systemd's userdb. Default: a numeric id there, as documented in `config/mod.rs`.
- The image's registry access (D153): the GHCR package starts private, and nothing protects `v*` tags, so any pushed
  tag publishes. Default: by hand, once (`.github/AGENTS.md`, "First release"): make the package public, add a tag ruleset.
- `CAP_NET_BIND_SERVICE` under systemd (D156): the unit grants it for the bind, and `dedensd` keeps it for its life
  (`CapEff` 0x400), though `listen` cannot change on reload. Default: as is. Alternative: `dedensd` clearing its
  effective and ambient capabilities once bound, as D122's drop ends with none.
- IPv6 in the packaged `dedensd.yaml` (D156): `127.0.0.1:53` only, since a host without IPv6 has no `[::1]` and the
  start fails. Default: as is. Alternative: `dedensd` skipping a loopback address the host lacks, with a warning.
- Crashes of test binaries in the coverage job (glibc x86_64, instrumented), each gone on rerun: a SIGSEGV of
  `rfc8484` (D107; run 42254972560, 2026-11-06; 300 runs on the VPS, with and without coverage and on `io_uring`, did
  not crash), and `free(): corrupted unsorted chunks` (SIGABRT) of `dedensd`'s `tests`, twice (run 43624984047,
  2026-11-14, and PR #64's first run), each time after `access::networks::a_network_that_is_no_network_stops_the_start`.
  `cargo llvm-cov` runs a binary's tests as threads of one process, so the culprit is any test in flight. `dedensd`
  has no `unsafe`: suspects are native code and io_uring, and the tests' client runtimes, dropped with QUIC operations
  in flight, which `dedensd` never does (D107). Default: hunt it, the coverage job on `cargo llvm-cov nextest` (one
  process per test names it), then that test under AddressSanitizer.
- DNS stamps of the other kinds (D102): `dedens_net::stamp` reads the DNSCrypt (0x01) and relay (0x81) kinds and
  refuses plain DNS (0x00), DoH (0x02), DoT (0x03), DoQ (0x04) and Oblivious DoH (0x05, 0x85) by name. The encrypted
  kinds name servers of transports we have (certificate hashes, host names with ports, bootstrap addresses, a DoH
  path), so `@sdns://...` could be an upstream of `dedens` and of the `forward` stage. Default: not read.
  Alternative: read them, as the published lists hold 497 of them, and map each to the transport's upstream.
- The authoritative stage's speed (D213, step 11): on one core `dedensd` answers at a third to six tenths of the rate of Knot and
  NSD (`docs/benchmarks.md`, "Authoritative service against Knot and NSD") and spends 2 to 3 times their CPU a query,
  mostly in user time, and its peak memory while loading the 268 000-record signed zone is almost three times its
  steady state. On the bench machine (step 00 of the speed-up) the ratio is 0.70 to 0.82 and the gap is user time
  alone, 5 µs a query: name comparison 3.2, the glue's bisections 1.2, allocations 0.4; the kernel side is cheaper
  than Knot's. Default: as is. Alternative: the speed-up phase's steps, the ranking of `docs/benchmarks.md`. The
  load's peak memory is not profiled yet.
- A DNAME has no text form in `dedens-proto` (`crates/dedens-proto/src/text/mod.rs`): a zone file with one fails
  ("write its RDATA as \# length hex"), so the bench's generated zone writes the generic form, and Knot's or NSD's
  signed zone files, which use the mnemonic, cannot be loaded as they are. Default: as is. Alternative: a text form
  for DNAME (RFC 6672 §2.1: one domain name), small, like `CNAME`'s.
