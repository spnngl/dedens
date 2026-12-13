# Transports

Decisions; the rules and the index are in [`README.md`](README.md).

- D26 (amended by D133, D134) `dedens-net` splits like `dedens-proto`: a sans-IO client core (retries, response
  matching, TC fallback, EDNS fallback, cookies) fed bytes and time, so tests drive drops, delays and forged replies
  exactly without a server; a thin compio layer moves the bytes, tested over loopback (D133: the cores also run over
  a simulated network; D134: the client's pools are generic over a seam, `Io`). Public at both levels: `Client` for
  the whole exchange, and the UDP and TCP exchanges for callers that pick the transport (`+tcp`, the
  forwarder). Rejected: an in-process test server (slower, less exact), real servers in CI (cannot forge a
  wrong ID or a drop). compio 0.19.2 until 0.20 is released.
- D27 (amended by D50, D53, D108, D114, D184, D190) Client behaviour:
  - UDP: a pool of sockets per server (D50); a random ID from `getrandom`, drawn 256 bytes at a time: a call costs
    846 ns on macOS, 14 ns on Linux (vDSO).
  - Matching: source address, ID and question (case-insensitive) or the datagram is dropped and the wait goes
    on, as hickory and Unbound do; miekg/dns fails on a wrong ID and CoreDNS checks the ID only. `0x20` case
    randomization of the question is an option, off by default as in Unbound; `dedensd` turns it on (D184).
  - dig's defaults: 3 tries, 5 s each. TC over UDP is retried over TCP. EDNS is dropped once on FORMERR or
    NOTIMP to an EDNS query (RFC 6891 §7), never on a timeout (RFC 8906); `+noednsneg` turns it off. A query
    changed by a fallback goes with another ID, so a late response to the query before cannot end the exchange
    (D114 says how the ID is drawn and when EDNS is dropped).
  - Cookies (RFC 7873 §5): the client cookie drawn from `getrandom` once per pair of source and server
    addresses, a memoized random function of both as §4.1 asks, without a hash to pick; server cookies kept
    per server for the life of the client, including the fresh one of a BADCOOKIE; BADCOOKIE retried with it
    over UDP, then over TCP (§5.3).
  - TCP (RFC 7766): one connection per server, queries pipelined and matched by ID in any order, each under an
    ID free on the connection (§6.2.1), the caller's put back in the response; the ID of a query that stopped
    waiting stays taken until its response comes. Idle close; edns-tcp-keepalive sent empty in TCP queries only
    and its timeout honoured when shorter, 0 taking no new query (RFC 7828); a closed
    connection retried once on a new one, as is one whose IDs are all taken. Queries are written whole by a task of
    the connection, so a query that stops waiting never cuts a message short; those queued meanwhile go in one
    write (D53), at most 1024 (D108). A write lasts the idle time at most, and a query that times out closes its
    connection once silent for `tcp::STALLED` (D190): a server that stopped reading or answering is replaced. A
    connection that cannot open fails each query waiting for it with its error. A connection slower than a try,
    waited for the source address of a cookie, costs that try, not the exchange.
- D31 (amended by D68, D114, D184) The sans-IO exchange (`dedens-net::exchange`) takes the query whole from the caller, ID and
  cookie in it, and owns no randomness or secret (D114: the IDs of changed queries come from the caller too); `0x20`
  takes its random bits as an option, which also turns on the exact-case match, so a randomized question is never matched loosely, and gives
  the response its question back in the case given (D184). Each step consumes the `Exchange`
  and returns `Send`, `Wait` or `Done`: a finished exchange cannot be fed. Only timeouts spend tries, and tries lost to a socket error or a slow connection; the TC,
  EDNS and cookie fallbacks each happen a bounded number of times. Stricter than dig: FORMERR and NOTIMP
  alone may leave the question out (D114); once a server has sent a cookie, a response without one is dropped, even
  without OPT (RFC 7873 §5.3 MUST), at the price of timeouts if that server loses cookie support mid-process.
- D68 (amends D31) An exchange that runs out of tries after dropping a response for its cookie fails as
  `Forged`, not `TimedOut`: "no response after N queries, responses with a wrong cookie dropped (RFC 7873
  §5.3)", so a packet cache answering with an earlier client's cookie is told from silence (UncensoredDNS,
  D67). Exit code 9, as a timeout (D33).
- D60 (amends D2; amended by D238) Encrypted transports come before DNSSEC: DoT, then DoQ and DoH, each in the client and CLI
  first, then in `dedensd`. DoT (RFC 7858) is D27's TCP connection with a TLS session on it: one pipelined
  connection per server, the same idle, keepalive and retry rules. The TLS stream splits into halves locked only
  while polled (futures-util); compio's split holds its lock across a read and would stall the writer. rustls
  with ring, which D71 has in the lock; TLS 1.2 and 1.3 (RFC 8310 §9); ALPN `dot` (RFC 9461 §4.1).
  - One crypto provider for every session, `dedens_net::tls::provider`, `ureq`'s downloads included (they
    are given it, with `ureq`'s `rustls-no-provider`: its `rustls` feature chooses aws-lc-rs since 3.6.0). Its
    groups and how it is built: D238. Rejected: aws-lc-rs for the post-quantum groups (a C build, cmake on every
    target, a second backend beside `ring`, D71).
  - Strict privacy profile by default (RFC 8310 §6.6): the OS trust store (`rustls-platform-verifier`, as D57),
    and the certificate must hold the name after `#`, else the host name given, else the address (§8.1).
    `--tls-ca=FILE` trusts the authorities of a PEM file instead; `--tls-insecure` any certificate, for tests.
    Rejected: dig's default, which verifies nothing without `+tls-ca`.
  - Queries over TLS are padded to a multiple of 128 bytes (RFC 8467 §4.1); padding the caller set is replaced.
    Replies to a padded query over TLS or QUIC are padded to a multiple of 468 bytes, with zeros, though the
    reply buffer is reused (RFC 7830 §3-4).
    The CLI refuses `+noedns` over TLS or QUIC, which would leave a query unpadded.
  - The CLI writes a TLS server `tls://HOST[:PORT][#NAME]`, or any server with `+tls`; port 853 unless given. An
    address, `[ADDRESS]:PORT` or with its zone, is taken as such before any name; a name for TLS is made only
    over TLS or QUIC.
  - Tests make their certificates with rcgen at run time, so no private key is checked in.
- D61 (amended by D109, D119, D175) DoQ (RFC 9250) goes through compio's QUIC (`compio-quic`, quinn-proto underneath), no QUIC of our own.
  One connection per server and certificate name, opened on first use: queries meanwhile wait for it instead of
  opening another. Each query goes alone on its own bidirectional stream, behind its length, with ID 0
  (§4.2.1) and no cookie, since QUIC checks the client's address itself. The connection closes after D27's idle
  time (§4.4) and is opened again on the next query; a query on a reused connection found closed goes again once
  on a new one, as D27's TCP. A try that times out on a reused connection with no datagram from the server since it
  began closes the connection with `DOQ_NO_ERROR` (`dial::Heard`): a live server acknowledges within a round trip
  (RFC 9000 §13.2.1), while one restarted at the same address knows nothing of the connection, sends nothing on it
  and its stateless reset is under another key (RFC 9000 §10.3), so the next try opens a new connection instead
  of waiting out the idle time (found by D185's tests, 2026-11-15). The try must have lasted three round trips and
  the default acknowledgment delay (§18.2), so one begun near its deadline closes nothing; a datagram of the old
  server read as a try begins puts the close off to the next try; a server whose every
  stream outlasts the try is taken for silent too (a request waiting for stream credit sends nothing), and its
  requests go again on a new connection. Rejected: a stateless reset key kept across
  restarts, which would end such a connection at once: it needs a secret kept on disk, and the threads of D66
  share their port, so one key among them lets a peer have a token for another thread's connection, which
  RFC 9000 §10.3.2 and §21.11 forbid. A query given up is cancelled with STOP_SENDING and RESET_STREAM (§4.3.1). A
  response is read up to its 2 + 65535 bytes, a longer stream being a protocol error; the server may open no
  stream (§4.3.3), the client allowing none.
  - TLS 1.3 only (RFC 9001 §4.2), ALPN `doq`, the same trust as D60 (strict profile). No 0-RTT, early data off: a query waits for
    the handshake, since one in early data could be replayed (§4.5).
  - Queries are padded as over TLS (§5.4), and carry no edns-tcp-keepalive (§5.5.2).
  - The CLI writes a QUIC server `quic://HOST[:PORT][#NAME]`, or any server with `+quic`; UDP port 853 unless
    given.
- D62 (amended by D82, D83) DoH (RFC 8484) waits for compio to release tokio's I/O traits on its streams (the `h2`
  crate needs them; draft on branch `feat/io-tokio-compat` of compio); no adapter of our own meanwhile.
  ~~HTTP/3 waits for compio too.~~ Queries go by GET by default, ID 0 so HTTP caches can keep them (§4.1), and
  by POST with `+https-post`, as dig.
- D82 (amends D62) DoH goes over HTTP/3 first, on compio's released `h3` feature (compio 0.19.2,
  `compio-quic/h3`, the `h3` crate 0.0.8) over the QUIC connection of D61; HTTP/2 follows when a compio release
  carries the `tokio::io` traits, as D62 says. `h3` calls itself "very experimental" and is pre-1.0 (API may
  change, bugs possible); accepted because compio's QUIC is the only QUIC we have (D61), HTTP/3 over it costs no
  adapter, and it sits behind `Transport::Https`, so replacing it touches one module. Rejected: our own HTTP/3
  (a protocol of its own to fuzz and keep), waiting for HTTP/2 (blocks DoH and ODoH on a compio release).
  The core is sans-IO like D26 and knows no HTTP version: `dedens-net::doh` makes and reads `http` types
  (`http` is a workspace dependency), so HTTP/3 and HTTP/2 carry the same code, for the client, `dedensd` and ODoH.
  - `Transport::Https`: the whole message, up to 65535 bytes, no length prefix (RFC 8484 §6). ID 0 as over QUIC,
    no edns-tcp-keepalive (RFC 7828 does not apply, §9), queries padded to 128 bytes and replies to padded
    queries to 468 bytes (D60). TC means the server could not get a full answer (§9), not a retry over TCP. A POST
    states its `content-length`: `cloudflare-dns.com` answers an HTTP/3 POST without it 405 (found by the live check
    of D84, 2026-11-01; HTTP/2 clients always send it, and `h3` does not add it).
  - Checked live (2026-11-01): `dns.google`, `cloudflare-dns.com`, `dns.adguard-dns.com`, `dns.quad9.net` and
    `dns.nextdns.io` answer GET and POST over HTTP/3 (the first, second and fourth advertise `h3` in Alt-Svc;
    AdGuard and NextDNS answer without one); `doh.opendns.com` and `doh.mullvad.net` do not answer HTTP/3.
  - `Template`: `https://host[:port]/path{?dns}`, or the same without the expression, `{?dns}` implied as dig and
    kdig take it (a provider's `https://doh.cleanbrowsing.org/doh/security-filter/` has none); the path of an
    SVCB `dohpath` (RFC 9461 §5), whose `dns` variable must be written. The one expression is `{?dns}`, or
    `{&dns}` after a query: any other RFC 6570 expression is refused, since DoH defines no other variable. No
    user information; a `dns` parameter of its own in the path is refused, as the server would read one of two.
  - A response is a DNS response if its status is 2xx whatever the rcode (§4.2.1), its content type
    `application/dns-message` (parameters and case ignored) and its body a DNS message. TTLs go down by the
    larger of `Age` and the time since `Date` (§5.1, RFC 9111 §4.2.3, without the response delay), to 0 at
    least: a copy a cache kept is not read as fresh. A bad `Age` is ignored (RFC 9111 §5.1); only the
    IMF-fixdate form of `Date` is read (RFC 9110 §5.6.7).
  - A server answers a GET with `cache-control: max-age` of the least TTL of the answer and of the SOA of the
    authority section (least of its TTL and MINIMUM, RFC 2308 §5), 0 without any, and a POST with none, which
    §5.1 makes uncacheable. Errors of the request are statuses without a DNS message: 405, 415, 400, 413.
    Whether the query is a DNS message is the caller's (FORMERR, §4.2.1).
- D83 (amends D62; completes D82; amended by D79, D109, D119) The client asks DoH over HTTP/3, `Transport::Https` in `dedens-net::http3`. RFC 9114 over a
  QUIC connection with ALPN `h3`, TLS 1.3 and the trust of D60 (RFC 8484 §3, strict profile).
  - One connection per server and certificate name, opened on first use and shared by concurrent queries, one
    request stream each. It is opened again after a GOAWAY or a close; a request a reused connection refused
    (GOAWAY, `H3_REQUEST_REJECTED`, closed) goes once more on a new one, as D61; a reused connection silent for a
    whole try is closed with `H3_NO_ERROR`, as D61. The endpoints and dialing are
    `dial.rs`, shared with DoQ; HTTP/3 lets the server open 16 unidirectional streams (control, QPACK), DoQ none.
  - No retry of its own: D27's rules for stream transports, ID 0, timeouts as QUIC. A status other than 2xx, a
    wrong content type or a body that is no DNS message is an error of the exchange, not a response (D82).
  - The CLI writes `https://HOST[:PORT][/PATH][#NAME]`, port 443; the path is that of the URL, else of
    `+https=PATH`, else `/dns-query`. `+https`, `+https-get` (default) and `+https-post` turn it on for any
    server, as `+tls` does. `+https` is refused with `+tcp`, `+tls`, `+quic` (one transport each), `+trace` (D40)
    and `+noedns` (the padding, D60); `+https-get` with `+https-post`.
  - HTTP/3 is the one version: there is no `+http3` option yet. HTTP/2 (phase 4, step 23) adds the version
    choice and may make HTTP/2 the default of `https://` (RFC 8484 §5.2), HTTP/3 on `+http3`.
  - A response reports transport `DoH`, `-v` and JSON `exchange.http` the HTTP version and status.
  - `providers.yaml`: `https` URLs are asked over HTTP/3 by `just providers`; `https_h2` holds those of servers
    where HTTP/3 does not answer (November 2026: no `h3` in Alt-Svc, or a handshake that stalls), parsed only,
    until HTTP/2 (D67).
- D78 (amends D69; amended by D79) ODoH crypto (RFC 9230) is `dedens-odoh`, sans-IO, for the one suite RFC 9230 §9 requires:
  DHKEM(X25519, HKDF-SHA256) (0x0020), HKDF-SHA256 (1), AES-128-GCM (1). HPKE (RFC 9180) is the `hpke` crate
  (0.15.1, MIT or Apache-2.0, RustCrypto primitives, features `aes`, `alloc`, `x25519` only, passes `cargo deny`);
  the response's AES-GCM (RFC 9230 §6.2 `derive_secrets`) is `ring`'s, which D71 has already, so two AES-GCM
  implementations are in the tree (`hpke`'s for HPKE, which `ring` cannot serve; `ring`'s for the response).
  Accepted: each has one job, and a second `ring` AES-GCM inside HPKE is the thing `ring` cannot offer. HKDF is
  ours, one HMAC of `ring` per `Extract` or `Expand` of at most one block (RFC 5869, tested on its A.1 vector):
  `ring`'s `Prk` cannot be wiped and its `expand` returns a `Result` that an infallible length would only
  `expect`. Rejected: HPKE on `ring` (its agreement API holds no static X25519 key and has no `DeriveKeyPair`: a
  target could not keep a key), our own HPKE (a key schedule to keep right for no gain; the crate passes RFC 9180
  Appendix A.1.1 here), the `odoh-rs` crate (D3: protocol code is ours; its code was read for the scheme only),
  `aws-lc-rs` (a second native crypto library next to `ring`; not evaluated further).
  - Configs: `Configs::parse` keeps the configs of version 1 with that suite and skips every other, as
    §5 tells clients and `odoh-rs` does: another version, KEM, KDF or AEAD, and one of ours that is malformed (a
    field past its config, bytes after its fields, an empty key or one that is not 32 bytes). A list whose own
    framing is broken (truncated, trailing bytes, empty) is an error, as is a list with no usable config
    (`WireError::NoUsableConfig`), so a caller never holds an empty list. `parse` then `encode` drops what was
    skipped. The key ID (§6.1) is computed once, with the config. How a client finds the list is out of scope of
    RFC 9230 §5; it is not specified here.
  - Messages: the bounds of §6.1 are checked when a message is built, so writing cannot fail. A plaintext holds
    the padding as a length: non-zero padding cannot be built, and one received is refused (§7, §8), as are
    trailing bytes and any message type but 1 and 2.
  - Padding: the caller chooses it; `query_padding` and `response_padding` round the DNS message to 128 and 468
    bytes (RFC 8467 §4.1, as D60 for DoH), as §11 tells implementations. Inside the encryption, so messages of
    one block have one size on the wire (tested). The last block stops where `encrypted_message` is full, so a
    message that fits unpadded fits padded (tested at the bounds). The live target of Cloudflare answers without padding.
  - Randomness comes in as an argument (`CryptoRng`), so tests replay RFC 9180's ephemeral key and odoh-go's
    response nonces; a target key is derived from a 32-byte secret the caller keeps (`DeriveKeyPair`), so no key
    generation or storage lives here. The docs of `encrypt_query` and `encrypt_response` warn that a replayed
    generator repeats the ephemeral key or the response nonce. `ResponseContext` is consumed by its response
    (`encrypt_response` is the one call that encrypts under the secrets, so a second would reuse the nonce
    input). `QueryContext` is borrowed by `decrypt_response`: opening encrypts nothing, and a proxy's forged
    answer must not cost the client the context of a query still waiting for the target's.
  - Secrets: the exporter secret, the retained query plaintext (it salts the response keys), the HKDF output,
    the AEAD key bytes, nonce and salt are `Zeroizing`, wiped when dropped. `hpke` wipes its own (shared
    secret, exporter secret, AEAD key and nonce, private key). The buffers holding the query plaintext are
    sized once, so no reallocation leaves a copy behind. Not wiped: `ring`'s HMAC keys, its `LessSafeKey`
    schedule and the HMAC tag buffer, the DNS messages and the response plaintext (`MessagePlaintext`, the
    buffer the response is sealed or opened in), and copies the allocator moved. Best effort, not a guarantee. No `unwrap`, `expect` or `as` in non-test code:
    the lengths are typed (`Field`, constant prefixes).
  - `ExchangeError::UnknownKey` is the 401 of §4.3 and every other failure of `decrypt_query` the 400. HTTP (the
    media type, §4.1's ban on caching, discovery) belongs to `dedens-net`.
  - Tests: RFC 9180 A.1.1, the vectors of `cloudflare/odoh-go` (the target side, byte for byte), the config
    Cloudflare serves, and round trips (`tests/odoh.rs`); the client side reads the odoh-go responses through
    the target's secrets (the vectors hold no ephemeral key). Failure paths are tested: small-order keys,
    ciphertext shorter than the tag, non-zero padding in a response, bounds. Fuzz targets `parse_odoh_configs`,
    `parse_odoh_message`, `odoh_decrypt` (seeded with a valid odoh-go query and response). A query encrypted here was answered by `odoh.cloudflare-dns.com` and its
    response decrypted (2026-11-01, one-off, not a test). Bench: `docs/benchmarks.md`.

- D79 (amends D69, D78, D83; amended by D94, D115, D117, D185) ODoH over HTTP/3 (RFC 9230 §3, §4), `odoh` feature, off by default: `dedens` asks a target
  through a proxy, `dedensd` serves as a target, and asks one through a proxy as a forward stage's server since D185. `dedens-proto::Transport::Odoh` is the transport, reported `ODoH`.
  - Messages: a client sends the encrypted query by POST to the proxy (RFC 9230 §4.1: media type
    `application/oblivious-dns-message` as content type and accept, `targethost` and `targetpath` in the query of the
    proxy's URI, which `+odoh-proxy=URI` gives as a plain `https://HOST[:PORT][/PATH][#NAME]`); `targetpath` keeps `/`
    unescaped, as the RFC's example, and escapes every other reserved character. Without a proxy (tests, a target
    asked directly) the POST goes to the target's URI. The query is ID 0 (RFC 8484 §4.1; RFC 9230 does not ask for
    it, DoH does, and a target answers the same) and not padded with EDNS: the padding is inside the encryption
    (`query_padding`, `response_padding`, D78), so the message is one block of its own. A response is read only from
    a 2xx of the media type (§4.3); a 3xx is an error (no redirect is followed). The request carries
    `content-length`: Cloudflare's target answers 400 to an HTTP/3 POST without it (found by the live check).
  - Configurations: fetched by GET from `/.well-known/odohconfigs` of the target (a convention, RFC 9230 §5 leaves
    discovery out; Cloudflare, `odoh-rs` and `odoh-go` use it) and kept per target. The fetch goes straight to the
    target, not through the proxy: a proxy relays POSTs of oblivious messages only (§4.1), and public ones relay no
    GET. Cost: the target sees the client's address (never a query, which is all §8 protects) and may link the query
    that follows to it by timing, so the fetch must be rare: the lifetime is `Cache-Control: max-age` less `Age` and
    the age `Date` shows (RFC 9111 §4.2.1), but never under an hour (`MIN_KEPT`) nor over a day (`MAX_KEPT`), whatever
    the target says, `no-store` and `no-cache` without field names included: the configurations are public keys, and
    Cloudflare's `no-cache, no-store` would otherwise cost a fetch per exchange; a skewed clock only shortens the
    lifetime, to the hour. `no-cache="field"` does not forbid keeping. At most 64 targets are kept (expired first,
    then the soonest to expire). A client of one exchange per process (`dedens`) fetches each run anyway: when the
    target forbids keeping and a proxy is used, it prints a warning on stderr (`odoh::Notice::ConfigsNotToBeKept`,
    from `Client::take_odoh_notices`), and `+odoh-config=FILE` (a file of the configurations as the target serves
    them, `Client::pin_odoh_configs`) fetches nothing: pinned ones never expire and are never fetched again, a 401 is
    an error then. `dedens` reads each such file once per run and pins it before the first query (`--repeat` asks
    again from memory; a target given two files keeps the later one's); a file that cannot be read or is no
    `ObliviousDoHConfigs` (§6) is a usage error (exit 2, D33), and no query is sent. Other discovery (through the proxy, SVCB) is in `docs/TODECIDE.md`.
  - Errors: a 401 (the target does not hold the key, §4.3) after configurations kept from the cache fetches them
    again and asks once more, when the target made it: with a proxy, a response
    with a `Proxy-Status` header holding an `error` parameter (RFC 9209) is the proxy's (`OdohError::Proxy`) and ends
    the exchange (a proxy that answers 401 for its own reasons must not make the client leak its address). A response
    that does not decrypt, and any error of the encryption, end it: the configurations are not at fault. After
    configurations fetched for this exchange, or pinned, a 401 ends it too (no loop, no second fetch). The cache is
    the client's own (`Client`, per target address and authority), not shared between `Client`s.
  - Client API: `Client::exchange_oblivious(query, target, proxy, options)` (not `exchange`, which refuses
    `Transport::Odoh` with `ClientError::OdohWithoutProxy`: the proxy is a second server). Randomness is
    `odoh::Entropy`, 64 bytes read from the OS when the exchange starts and wiped when dropped, so an OS failure is
    an error (`OdohError::Random`); `encrypt_query` draws 32 bytes, `encrypt_response` 16 (tested), and a draw beyond
    the 64 gives zeros and fails `Entropy::finish`, which the caller asks after the encryption, so that no draw panics
    and none is silently weak. The proxy URI is a plain one, not an RFC 9230 §4.1 URI Template: one that already
    holds `targethost` or `targetpath` is refused (`OdohError::ProxyVariables`). A message may be a kilobyte over
    a DNS message's cap (`odoh::MAX_BODY`: the header, the encapsulated key, the tag and the padding), at the HTTP
    reader and at `classify`. The HTTP side is sans-IO functions in `dedens-net::odoh` (`request`, `configs_request`, `response`, `configs_lifetime`, `classify`,
    `target_response`, `configs_response`) over `http` types, tested without a socket; the fuzz target
    `read_odoh_http` covers the readers of outside data.
  - CLI: `+odoh-proxy=URI` with an `https://` target server (D83's); usage errors (exit 2) without such a target, with
    `+tcp`, `+tls`, `+quic`, `+https-get` or `+trace`; `+noedns` is accepted (the padding is not EDNS's); a build
    without the feature refuses the option.
  - `dedensd`, feature `odoh`: a section `odoh:` makes each `https://` listener a target at its path (default
    `/dns-query`): a POST of the media type is opened, asked of the pipeline as a query over `Transport::Odoh`
    (padded replies are the encryption's, so the pipeline's EDNS padding is off for it) and answered sealed with
    `Cache-Control: no-cache, no-store` (§4.1); a key that is not the target's is 401 and a message that does not
    open 400 (§4.3, D78). `GET /.well-known/odohconfigs` answers the configurations with `max-age=3600`, unless the
    listener's own path is that one (the listener wins). Plain DoH stays served at the same path. The key is the
    secret of `odoh.key`, a file of 64 hexadecimal digits (`openssl rand -hex 32`; at most 256 bytes, read into a
    buffer wiped on drop; a file others can access is refused and one its group can access warned about on Unix, D115), else a random one made at
    start (so the configurations change at each start). A reload keeps the key and never reads the file again: a
    changed `odoh` section (the key file's path) is ignored with a warning (it takes a restart), and a key file that
    went bad fails no reload. `odoh` without an `https://` listener is an error. Metrics: `dedensd_doh_queries_total`
    gains status 401 and counts no configurations GET (not a `DoH` query). The unauthenticated decapsulation per
    POST is bounded since D117.
  - Not here: HTTP/2. The proxy role is D94's, `dedensd` as a client D185's.
  - Checked live (2026-11-01, `dedens @https://TARGET/PATH +odoh-proxy=PROXY example.com A`, the targets and
    relays of `DNSCrypt/dnscrypt-resolvers` `v3/odoh-servers.md` and `odoh-relays.md`): every target below answers
    HTTP/3 and serves, at `/.well-known/odohconfigs`, one config of version 1 with the one suite of D78 (no other
    suite, no unusable config, in any of the five or the dnscry.pt ones): `odoh.cloudflare-dns.com` (`no-cache,
    no-store`, so the warning above; its key is the one of `testdata/odoh/odohconfigs-cloudflare.bin`),
    `odoh.crypto.sx`, `doh.tiar.app` (path `/odoh`), `dope.snowstorm.love` and `doh.tiarap.org` (path `/odoh`); the others send `max-age=86400` or no `cache-control`, so no warning. Each answered the CLI asked directly (the target as
    its own proxy) and through `odoh-relay.edgecompute.app` (Fastly, path `/`, HTTP/3: `targethost` and `targetpath`
    with `/odoh` and `/dns-query` accepted), except `doh.tiarap.org`, which this relay refuses (403 for that
    `targethost`, also with a plain `curl`). The other listed relay, `odoh-relay.numa.rs/relay`, advertises `h3` in
    Alt-Svc but answers no QUIC packet from here (`aioquic` too), so every try times out (exit 9); over HTTP/2 it
    answers (`curl`: 400 for a bad message), which waits for step 23. A wrong key (the configurations of another
    target, `+odoh-config=`) is a 401 from Cloudflare and `doh.tiar.app`, direct and through the Fastly relay, so
    the exit is 10 with the 401 and no second fetch, as pinned configurations say. Pinned right ones
    (`+odoh-config=` on the file `curl` saved) fetch nothing and work through the relay, with or without EDNS.
    The responses decrypted every time; those of `odoh.crypto.sx`, `doh.tiar.app` and `doh.tiarap.org` carry their
    own EDNS padding to 132 bytes, the other two none. Checked live later, 2026-11-01 (`just odoh-live`): a key rotation
    cannot be provoked on a real target, but a key it does not hold stands for one: `Client::keep_odoh_configs`
    keeps such configurations as a fetch (pinned ones never refetch), and `odoh.cloudflare-dns.com` and
    `doh.tiar.app` each answered 401, then the real ones were fetched once and the query was answered; pinned,
    the same configurations ended in the 401. Our `dedensd` as a target for a client that is not ours: Cloudflare's
    `odoh-rs` 1.0.5 sealed three captured queries at paddings 0, 17 and 400 to its configurations over HTTP/3
    (`aioquic`) and opened every response; 401 for a key it does not hold, 400 for a damaged ciphertext
    (`tests/interop/odoh.py`). Not checked live: that a target refuses a badly padded query (tests only), and the
    size on the wire of our padded query.
  - Tests: `crates/dedens-net/tests/odoh.rs` (the request of §4.2, §4.3's statuses, the captured Cloudflare
    headers and configurations, a loopback target direct and through a loopback proxy, the 401 refetch, and the
    ignored live one), `tests/interop/odoh.py` (by hand: `odoh-rs` against `dedensd`),
    `apps/dedensd/tests/odoh.rs` (the real `dedensd` as target), `apps/dedens/tests/odoh.rs` (the command).

- D185 (amends D41, D65, D79; builds on D84, D94, D100, D117) `dedensd` asks Oblivious DoH targets too (RFC 9230 §4,
  feature `odoh`), so that the upstream that reads its queries never sees its address: a forward stage's
  `odoh_proxy: https://IP[:PORT][/PATH][#NAME]` (port 443, path `/dns-query` unless set, an address only, as D84's
  servers) makes every `https://` server of the stage a target asked through that proxy; the others are asked as
  before. The same split as the CLI's `@https://TARGET +odoh-proxy=PROXY` (D79) and the stage's `relays` (D100).
  Refused: `odoh_proxy` with no `https://` server in the stage (a setting that does nothing is a mistake), a proxy
  that is not `https://`, and any `odoh_proxy` in a build without the feature. Rejected: an `odoh://` scheme (no such
  URI scheme; the CLI writes the target as an `https://` server), a proxy for each server (one list for the stage is
  what an operator keeps, as D100 found), and for now several proxies drawn per query as D100's relays (one proxy
  until a deployment needs a second; a down proxy fails over to the stage's next server meanwhile).
  - Held: `Via::Odoh { name, path, proxy }` in `dedens-server` beside `Via::Https`, `proxy` an `OdohProxy { addr,
    name, path }` shared by the stage's targets; the crate stays free of `dedens-net`. A target prints as the
    `https://` server it is written as; the proxy is the stage's, as relays are. `apps/dedensd/src/serve/upstream.rs`
    makes both `dedens_net::client::Server`s and calls the thread client's `Client::exchange_oblivious` (D79): no
    new client code.
  - Configurations: D79's, unchanged: fetched by GET from the target's `/.well-known/odohconfigs`, straight to the
    target and not through the proxy (proxies relay POSTs of oblivious messages only, D94), on the first query of
    each thread, and kept per thread client between an hour and a day; a 401 under kept ones fetches them again once
    and asks again (a key the target changed); a response that does not decrypt, or a proxy's error (a
    `Proxy-Status` with `error`, RFC 9209), ends the try. What it leaks: the target sees `dedensd`'s address at each
    fetch, at most once an hour a thread (N threads, N fetches), and may link the query that follows by timing; never
    a query. Rejected: a pinned file of configurations as the CLI's `+odoh-config` (the CLI needs it because it
    fetches each run; a long-running `dedensd` fetches rarely, and a pinned key breaks at the target's next rotation
    until a reload), and configurations shared by the threads (a lock on the query path for a fetch an hour).
  - Connections: the thread client's HTTP/3 pool (D84), one connection to the proxy and one to the target (the
    fetches) per thread, closed after 10 s idle. A stopped `dedensd` closes its QUIC connections (D157), so the next
    query connects again (`d185_a_target_restarted_with_another_key_is_asked_again`); one that went away without
    closing them (killed) costs each pool on the way one silent try, after which the pool closes the connection (D61,
    D83; `d185_a_target_killed_and_restarted_is_asked_again`).
  - Tries and failover: the stage's `timeout_ms` and `tries` per server, as for any server; a failed target (the
    proxy down, a proxy error, a 401 after the refetch, a response that does not open) sends the query to the next
    server, then SERVFAIL (D41). No fallback straight to the target: asking it without the proxy hands it the address
    the proxy hides (as D100). Trust: the proxy's certificate and the target's are both checked against
    `upstream_ca`, else the system's roots (D65); the proxy never sees the query, the target never the address.
  - Messages: the query is ID 0, D41's (our EDNS with DO, none of the client's options), and is not padded with EDNS
    (`dedens-net` pads TLS, QUIC and HTTPS only): the padding is the encryption's, to blocks of 128 bytes for a
    query and 468 for a response (RFC 9230 §11 points to RFC 8467's sizes, D78). A response is at most
    `odoh::MAX_BODY` (a DNS message's cap and a kilobyte, D79). D111's checks apply as to any server.
  - Budgets: none added. An ODoH upstream query costs a thread an HPKE seal and an open (51.6 µs and about 1 µs,
    `docs/benchmarks.md`, D78), only on a cache miss and under D47's limit of upstream queries; the shared path gains
    one `match` arm, so no new bench. Logs: the target is logged as its server (`https://IP:PORT/PATH#NAME`) as any
    upstream; `dedens-net` logs the ODoH response and the refetch at debug.
  - Tests: `apps/dedensd/src/config/upstream.rs` (the syntax and its refusals, with and without the feature),
    `crates/dedens-server/tests/stages.rs` (the printed forms), `apps/dedensd/tests/odoh.rs` (`d185_*`: a `dedensd`
    forwarding through a `dedensd` proxy to a `dedensd` target, a refused proxy failing over to the next server and
    else SERVFAIL, a target restarted with a new key answered after the refetch), `fuzz/seeds/odoh.yaml` (D181).

- D80 (amends D69) CoAP is our own sans-IO codec, `dedens_net::coap` (RFC 7252, RFC 7959, RFC 8132), for DoC (RFC 9953):
  no crate of CoAP is pulled in, since DoC needs a small part of it and the rest would carry its own socket, clock
  and randomness, which D26 keeps out of the exchanges. It is not behind the `doc` feature: the module has no
  dependency, and the fuzz target and tests build it anyway. The socket is step 13's.
  - `Message` parses and writes every datagram of the RFC, options kept in order whether known or not, so a message
    of minimal encodings writes back byte for byte. An unknown critical option is reported (`unknown_critical`),
    never dropped (RFC 7252 §5.4.1); the answer is the caller's.
  - `exchange::Exchange` is the client of one request, confirmable only, fed time and datagrams like D26's: the
    caller passes the first message ID, the token and a seed, the jitter between ACK_TIMEOUT and 1.5 times it
    being a xorshift of that seed. Piggybacked and separate responses (empty ACK, then a confirmable response it
    acknowledges), RST, duplicates and a response of an unknown token (RST) follow RFC 7252 §4-5. A separate
    response is waited for `separate_timeout` (93 s, MAX_TRANSMIT_WAIT: the RFC gives none).
  - Block-wise (RFC 7959): Block2 responses are reassembled up to 65535 bytes, a follow-up asking for the next
    block in a new message ID and the same token; the server's smaller block size is followed. The ETag is
    compared across blocks (a change is `Failure::ETagChanged`), and `Params::require_etag` (off by default, the
    RFC only asks the server for one) makes a first block with More set and no ETag `Failure::MissingETag`: without
    it two versions of a body would be put together unseen. A request over `block1_size` goes in Block1 blocks, 2.31 answered by the next one, the server's
    smaller size followed. A follow-up for a Block2 carries the request's payload when the request went whole, as
    a FETCH body is part of the cache key (RFC 8132 §2) and a server keeping nothing needs the query again;
    aiocoap's and libcoap's clients send none, and their servers do not need it (libcoap's
    `coap-server` answers our follow-ups with the body as well). Block1 requests' follow-ups carry none (RFC 7959
    Figure 10).
  - `server::Dedup` remembers the reply to a confirmable request by (endpoint, message ID) for EXCHANGE_LIFETIME
    (247 s), at most a given number of entries, the oldest dropped first, only for a message that is new; a duplicate
    gets the same reply, at most `MAX_RETRANSMIT` times (D105).
  - Fuzz: `parse_coap` reads arbitrary datagrams; `coap_doc` is stateful, an `Exchange` against a model of the
    listener (`coap::dns::query` and `response`, a `Dedup`, the Block1 and Block2 sizes, a body that changes between two
    blocks, retransmission, duplicates, time, bytes of any kind for a reply) holding that a body is one of the
    server's, whole.
  - `docpath` is `SvcParam::DocPath(Vec<Box<[u8]>>)` (RFC 9953 §3.2, key 10): the wire is `alpn`'s with empty
    segments allowed, the text a comma-separated list, no segment the root path. One empty segment prints in the
    `key10="\000"` form, a single empty item being no different from the empty list in the text.
  - Tests read datagrams captured from aiocoap (`capture.py`) and from libcoap 4.3.5b (`capture_libcoap.py`, its
    `coap-server` and `coap-client` through a logging proxy, `testdata/coap/`; the real DNS answers of 2808 and
    1280 bytes it blocks are DoH captures). Checked live against libcoap: our client against `coap-server` (FETCH
    of a stored DNS answer, Block2 in 3 blocks of 1024, Max-Age 60 by default), and `coap-client` against
    `dedensd` (below, D81). Taken from the captures: libcoap's client sends an empty token, Uri-Port and Request-Tag
    on every request; its server blocks at 1024 by itself with ETag and Size2, answers a Block1 PUT 2.31 per block
    then 2.01, sends a separate response as an empty ACK then a CON, a NON request a NON response; a lost request or
    ACK is sent again after 2.4 s. Not checked: DTLS, OSCORE (not built), Observe.
- D81 (completes D80; amended by D95, D105, D109) DoC, DNS over unprotected CoAP over UDP (RFC 9953), behind
  the `doc` feature of `dedens`, `dedensd` and `dedens-net` (D69): the client `Transport::Coap`
  (`dedens_net::doc`), the `dedens` options `@coap://HOST[:PORT][/PATH]` and `+coap` (port 5683, the root path
  unless given), the `dedensd` listener `coap://ADDR[:PORT][/PATH]`. The sans-IO halves are D80's `coap::dns`: the
  client's `request`, the server's `query`, `response`, `error`.
  - Client: one confirmable FETCH per query on a UDP socket of its own, DNS ID 0 (§4.2.2), Content-Format and
    Accept 553, no Uri-Host or Uri-Port (the server is the one named). A response in blocks must carry an ETag
    and keep it (`require_etag`, D80): a server that sends none is refused beyond the first block. The retransmission is CoAP's (RFC 7252
    §4.2), so the DNS tries are 1 (§4.2). The Max-Age of a 2.05, 60 s when absent, is added to each TTL, to at most
    2^31 - 1 (§4.3.2); a response in blocks is put together. A code other than 2.05, another content format and a
    body that is no DNS message are errors of the exchange (§4.3.1), not responses. Over `+trace`, `+tcp`, `+tls`,
    `+quic`, `+https` it is a usage error. Built without `doc`, asking for CoAP is a local error. The report says
    `CoAP`, JSON `coap`; `-v` logs the code, Max-Age and blocks (`tracing` debug).
  - Server: a FETCH, or a POST (RFC 9953 defines FETCH only; accepted as the same query), to the listener's path.
    Codes (§4.3.1): 4.04 another path, 4.05 another method (GET included), 4.15 a content format other than 553 or
    none, 4.06 another one accepted, 4.02 a critical option unknown, a Uri-Query or a bad block, 4.00 no body,
    4.13 a body in Block1 blocks (a server keeps no request state, a query fits one datagram), and from RFC 7252
    §5.7.2, §5.10.8: 5.05 for a Proxy-Uri or Proxy-Scheme (no forward-proxy, and no own names to take a proxy
    request for itself as local), 4.12 for an If-None-Match, or an If-Match with a tag (the resource has no stable
    tag to match; an empty one, any representation, passes). Uri-Host and Uri-Port are accepted, whatever they
    say: one resource tree serves every authority. A DNS failure
    upstream is the pipeline's SERVFAIL in a 2.05 (§4.3.1). The Max-Age is the least TTL, which is taken from every
    TTL (§4.3.2, the RECOMMENDED algorithm). A response over 1024 bytes goes in Block2 blocks of 1024, each cut
    again from a new query (the follow-up carries it, D80), or of the size a request asks; each block carries
    an ETag, the FNV-1a hash (8 bytes, written out so that servers of two versions agree) of the body as cut, so
    TTLs less their least: an answer that changed between two blocks fails the client's transfer (RFC 7959 §2.4),
    its Max-Age, which moves with the clock, not part of it. libcoap's and aiocoap's
    clients send no body with the follow-ups, so a FETCH or POST with no body that asks for a Block2 past the first
    (`coap::dns::Query::Block`) is answered from the response sent in blocks, kept by (endpoint, Request-Tag, RFC 9175
    §3.2; empty if none), 64 per socket (`server::Blocks`), from the first block and not moved by the follow-ups, for
    `EXCHANGE_LIFETIME` at most, and served a bounded number of times (D105): found by libcoap's `coap-client`
    getting 4.00 for the second block of a 2649-byte answer, as the RFCs do not say how a server finds the response
    again. No such response kept is 4.00. CON requests are
    deduplicated (`Dedup`, 4096 entries, `EXCHANGE_LIFETIME`; the NON ones for `NON_LIFETIME`, D105) and answered
    by a piggybacked ACK, never a separate
    response; a NON request gets a NON response, its message ID from a counter that starts at random (RFC 7252
    §4.4); a ping, and a CON message with a format error whose ID can be read (`Message::reject`, §4.2), get a RST;
    a NON one, or one of another version, is dropped. The path is read as written, no
    percent-decoding; `?` and `#` in it are refused at configuration.
  - Unprotected: `dedensd` logs a warning at start for each `coap://` address, NOT RECOMMENDED (§6). DTLS and
    OSCORE are not built; the proxy parts (§9.2 redirects, §9.3 hop limit) are ignored: see `docs/TODECIDE.md`.
  - Checked live: libcoap 4.3.5b's `coap-client` against `dedensd` (`listen: ['coap://127.0.0.1:56840/dns/query']`,
    forwarding to 8.8.8.8): FETCH of a small query (`gmail.com MX`) 2.05 with the content format and a Max-Age;
    a 2649-byte answer (`cloudflare.com TXT`) in 3 blocks of 1024 and with `-b 64`, whole; NON gets NON; a lost
    request (`-l 60%`) is sent again and answered; 4.04 for another path or the root, 4.15 for another content
    format, 4.06 for another accept, 4.05 for GET. A lost ACK (a duplicate) is checked by the test only.
  - Not done: GET with `?dns=`, which the RFC does not define; a `coap://` upstream of the `forward` stage; the
    discovery by SVCB `docpath` (§3.2, D95).
- D95 (amends D81; amended by D109) DoC discovery by `rt=core.dns` in `/.well-known/core` (RFC 9953 §3.1, RFC 6690), the `dedensd`
  listener's answer and `dedens +doc-discover`, behind the `doc` feature:
  - Server (`coap::dns::discovery`, before D81's `query`): a GET of `/.well-known/core` answers 2.05 in Content-Format
    40 with one link, `<PATH>;rt=core.dns;ct=553`, `PATH` the listener's path (a socket has one: one link per DoC
    listener); the root path is `</>`, a path that starts with an empty segment is written after `/.` (else the
    link would read as an authority), and bytes a path cannot hold are percent-encoded. A `rt=` query filters (RFC 6690
    §4.1) on a complete value or a `*` prefix; no match is 2.05 with an empty payload, and any other query is ignored,
    as §4.1 allows. 4.05 for another method, 4.02 for an unknown critical option, 4.06 for an Accept other than 40,
    4.12 as D81 for the preconditions; a NON request gets a NON response; a request with a Proxy-Uri or Proxy-Scheme
    is not the listing and goes on to the forwarding refusal of D81. A listener path of `/.well-known/core`, or with a
    segment `.` or `..` (a Uri-Path is never one, RFC 7252 §5.10.1: no request could reach it), is refused at
    configuration.
  - Client: `Client::discover_doc(server, timeout)` sends a GET with Accept 40 and `rt=core.dns` and returns the paths of the
    links to take, in the order listed. `coap::link::parse` reads RFC 6690 §2 (whitespace tolerated around `;`, `,`
    and `=`, as the RFC's own examples need): `rt`, `if`, `sz` and `ct` once, a repeated `rel` takes the first,
    `ct` a u16 or a list of them, other attributes checked and dropped; a syntax error is `DocError::Links`, a payload
    that is not Content-Format 40 `DocError::NotLinks(format)`. A link is taken when it has the type `core.dns`, a
    `ct` with 553 or none, no `anchor` and a `rel` of `hosts` or none. A link's target is resolved against
    `coap://SERVER/.well-known/core` (RFC 3986 §5.2) and taken only when it is a path on the same IP address and port
    (a host name never matches: no lookup); a link to another server is refused, since a forged list must not send
    the queries away, and does not fail the lot when another link is fine. Each segment is percent-decoded after the
    dot segments are removed (RFC 7252 §6.4); a `?`, a `#`, a bad percent-encoding or a decoded `.`/`..` is refused.
    The fuzz target `parse_link_format` reads arbitrary bytes, and the list the server writes for any path back
    to that path: it found the encoding and the empty first segment above.
  - `dedens +doc-discover @coap://HOST[:PORT]` (or `+coap`; option `doc_discover`, `--doc-discover`): before each
    query, the server is asked and the first path is the Uri-Path of the FETCH; the report says `(discovered /PATH)`,
    JSON `doc_path`. Never automatic: §6 allows discovery only from a trusted source, and `dedens` does not tell
    one from another, so the user asks for it for the server they name. It is a usage error with a path in the URI
    (the path is found, not given), with a non-CoAP server or with none (exit 2); a discovery that gets no reply
    exits 9, and an empty list, no resource of that type or refused links exit 10: the server answered (D33).
  - Cut: discovery by SVCB `docpath` (§3.2). The request is built from the ALPN, `coap` for CoAP over TLS (RFC 8323) or `co`
    for CoAP over DTLS (RFC 9952), and the unprotected CoAP of D81 has none: neither is built, so the key stays
    parsed and unused. See `docs/TODECIDE.md`.
  - Checked live: libcoap 4.3.5b's `coap-client -m get coap://127.0.0.1:56840/.well-known/core` against `dedensd`
    (listener `coap://127.0.0.1:56840/dns/query`) gets `</dns/query>;rt=core.dns;ct=553`, with `?rt=core.dns` the
    same and with `?rt=other` an empty payload, 4.05 for `-m post`, 4.06 for `-A 41`; `dedens +doc-discover
    @coap://127.0.0.1:56840 example.com` finds `/dns/query` and gets the answer.
- D102 (amended by D98, D100) DNS stamps (draft-denis-dns-stamps-02, archived) are read and written by `dedens_net::stamp`, sans-IO, behind
  the feature `dnscrypt` (off by default, no dependency), for the DNSCrypt client and the relays of Anonymized
  DNSCrypt, which take their servers from the `sdns://` strings `DNSCrypt/dnscrypt-resolvers` publishes:
  - `Stamp` is `DnsCrypt` (0x01: properties, address, 32-byte Ed25519 provider key, provider name) or `Relay`
    (0x81: address). `FromStr` reads, `Display` writes. The other kinds the draft defines (plain DNS, DoH, DoT, DoQ,
    ODoH target and relay) are refused with the kind's name (`StampError::Unsupported`), an identifier it does not
    define as `UnknownKind`; the DoH, DoT, DoQ and ODoH kinds map to transports we have and wait in `docs/TODECIDE.md`.
  - A stamp that is read is written back byte for byte, so nothing is normalised: the base64url is canonical (no
    padding, the unused bits of the last character zero, the alphabet of RFC 4648 §5: `StampError::Base64` for any
    other text of the same bytes), an address is the one text it is written as (`[2001:db8::1]:53`, no zeros before a port, `StampError::Address` for
    `[2001:0DB8::1]`) and keeps its port or the lack of one, a provider name its case and is the
    text of a name without its final dot (never the root, at most 255 bytes, no escape that makes the text differ), the
    properties' reserved bits are zero when written and ignored when read (§3.4 MUST). The
    draft's own example B.2 is not canonical (its last character has bits set that no byte uses): it is refused as
    base64, as `go-dnsstamps` (`dnscrypt-proxy`'s) `RawURLEncoding.Strict()` refuses it; the test says it, and that the
    draft's payload with the bits cleared is refused by its kind (an erratum to report). Unlike `go-dnsstamps`, which
    drops a default port when it writes, a port is written as it was read.
    Rejected: a lenient reading, which writes back another text than it read.
  - The address is an IP literal, IPv6 in brackets, with a port from 1 to 65535 or none (`Endpoint`); none is
    443, the draft's default for DNSCrypt. A relay stamp without a port is read too, against §4.7.2's "mandatory",
    as `dnscrypt-proxy` does: 237 of the 315 published relay stamps have
    none. A host name is no address here: refused.
  - Not checked: that the key is a point of the curve, or the provider name's `2.dnscrypt-cert.` form: the DNSCrypt
    core finds out when it fetches the certificates.
  - Tests (`tests/stamps.rs`): the draft's examples, and the 401 DNSCrypt and 315 relay stamps of `public-resolvers.md`
    and `relays.md` (copied into `tests/testdata/stamps/`, with the commit and the date) read back byte for byte,
    their 497 other stamps refused by kind; fields cut short at every length, bytes after the last field, a key of
    another length, bad addresses and names refused. Fuzz: `parse_dns_stamp` (what is written reads again as the same
    stamp; a relay is written as it was, a resolver but for the reserved bits), seeded by stamps of the lists.
- D105 (amends D81; amended by D113) `dedensd` CoAP server limits (audit S7, S9, L10, E7), as D47 bounds the other listeners:
  - Replays (RFC 7252 §4.5, §4.8): `Dedup` sends the kept reply again at most `MAX_RETRANSMIT` = 4 times per entry
    (`coap::MAX_RETRANSMIT`, shared with the client's `Params`), the retransmissions a client makes, so every one of a
    client's is answered; then the message is still a duplicate (never processed again) but gets silence, until the
    entry expires. A duplicate arriving before the reply is kept is silent and costs none. Without it a spoofed source
    got a ~1 KB reply for each ~40-byte datagram repeated for `EXCHANGE_LIFETIME`; the same CON sent 100 times is now
    answered 5 times at most. NON requests are deduplicated too, for `NON_LIFETIME` (145 s; §4.5 SHOULD, §4.8.2), with
    no reply kept: a duplicate is dropped. Not covered: a message with a new ID, CON or NON, is a new request, so a
    spoofed source is amplified as with plain UDP DNS; D113 limits the rate of a source network, and sends a source over it nothing.
  - Block2 follow-ups (D81): the response kept in `Blocks` is served at most `(1 + MAX_RETRANSMIT)` times its size in
    bytes (`Found::Spent`, then silence), whatever the message IDs, and a follow-up neither stores it again nor moves its
    clock. Bytes, not blocks: the client picks the block size, a 64-byte client of a 2649-byte answer needs 42 requests,
    which a count of blocks at 1024 would cut off. By design (audit L10): a follow-up replays the TTLs of the
    response as it was cut at first, not re-resolved, so the data a client reads may be up to `EXCHANGE_LIFETIME` (247 s)
    old, the time the entry is kept from the first block; the ETag of the blocks stays the same.
  - Parsing: `Message::parse` reads at most `MAX_OPTIONS` = 64 options, past it `ParseError::TooManyOptions`, a format
    error like the others (a CON gets the RST of §4.2). The RFC sets no limit; a DoC request has about ten options. A
    datagram of zeros made ~65 K empty options, a list of 32-byte entries of ~2 MB per datagram (an empty option
    allocates nothing). The client reads responses with the same limit. Not done: the audit's other idea, option
    values as ranges into the datagram.
  - Receive buffer: 2048 bytes (`MAX_REQUEST`), plus one to tell a datagram over it from one that fits. A datagram over
    it is parsed from its first 2048 bytes: a CON or NON request gets 4.13 with Size1 = 1024 (RFC 7959 §2.9.3, §4),
    anything else is dropped. The largest legitimate request is a query of 1024 bytes (`BLOCK_SIZE`; a DNS query is far
    under, EDNS padding included) with 4 bytes of header, 8 of token and options of a few dozen bytes: the other 1024 are
    slack. The server also takes a body of 1025 to ~2030 bytes with no Block1; it advertises 1024. RFC 7252 §4.6 says a
    message SHOULD fit one IP packet, and suggests 1152 bytes for a path of unknown MTU: a bound the 2048 is over.
  - Tasks: 256 requests are answered at once per socket (`Slots`, as D47's TCP connections), so a thread answers at
    most n listeners × 256 (four `coap://` listeners reach its 1024 upstream queries; one is the usual case). The
    `Dedup` is looked up first, so a duplicate is answered from what was kept even with the slots full; a new request
    takes a slot and is noted only then: past 256, it is dropped silently, not noted, and its retransmission is asked.
    Silent, with no 5.03 (a deviation from §4.2, in `coverage.md`), as D47 drops past its limits: answering under
    overload costs more than the request, and a 5.03 still costs a send.
  - E7: the first response is sent, then the buffer `send_to` gives back is kept in `Dedup`: no copy for it. A copy
    of the DNS response goes to `Blocks` only when its block has more after it (`coap::dns::more_blocks`, which reads
    the request as `response` does: a malformed Block2 is no block); the follow-up path copies the kept response once,
    as `response` needs a `Vec` to take the TTLs off.
  - Tests: the trigger datagrams are built by hand from the audit's (zeros after a header, a bare FETCH), not captured:
    they hold no DNS data, and what they check is the server's count and bounds (AGENTS.md's real-data rule is for
    the DNS content, which the existing captures keep). Fuzz: `parse_coap` asserts the options cap, and `coap_doc` the
    replays per message ID and `more_blocks` against the reply.
- D109 (amends D61, D81, D83, D95; amended by D119, D175) The client's QUIC, HTTP/3 and CoAP exchanges are bounded by what the server sends and
  by the query's deadline (audit step 06):
  - DoH over HTTP/3 (RFC 9114 §4.2.2, §7.2.4.1): the client's SETTINGS carry `SETTINGS_MAX_FIELD_SECTION_SIZE` of
    8 KiB (`MAX_RESPONSE_FIELD_SECTION`, `http3.rs`), where h3 states none; a response with a larger header section
    is refused as a stream error (`Http3Error::Stream`), the request not sent again. 8 KiB is ten times the largest
    header section of the responses captured from Cloudflare, Google, Quad9 and AdGuard (797 bytes, counted as
    RFC 9114 §4.2.2 does: name, value and 32 per field; `testdata/doh/*.headers`) and what servers commonly
    take of a request; a server that sends more is no DoH server worth asking. The body limit is unchanged, and the
    QUIC receive windows are step 12's.
  - DoQ (RFC 9250 §4.3.3): a response stream that is not one message behind its length closes the connection with
    `DOQ_PROTOCOL_ERROR` (2). The pool does not reuse it (a closed connection is not, D61), and the query is not sent
    again on a new connection (D27's retry is for a connection found closed, not for one closed here): the error is
    the server's.
  - DoC (RFC 7252 §4.8, §5.2.2; RFC 7959 §2.4): the CoAP exchange, with its retransmissions, the wait for a separate
    response after an empty ACK (93 s) and the blocks, ends at the DNS exchange's deadline, as over the other
    transports: `DocError::TimedOut`, which the client turns into the exchange's timeout, `Failure::TimedOut` with
    one send (D81: the DNS tries are 1). A blackholed server holds a query for the timeout, not for 93 s or more.
    The discovery (D95) is bounded the same way: `Client::discover_doc` takes a timeout and ends at its deadline
    with `DocError::TimedOut`; `dedens` gives it the query's `+time`, so a silent server holds `+doc-discover` for
    the timeout, then the query for another, and the CLI exits 9 (D33's no reply).
- D175 (amends D61, D109) A DoQ response whose Message ID is not 0 (RFC 9250 §4.2.1) is a protocol error, as D109's
  framing error: the client closes the connection with `DOQ_PROTOCOL_ERROR` (2) and fails the try with
  `QuicError::MessageId`, the query not sent again (§4.3.3 SHOULD). Passed on to the exchange, such a
  response was dropped as not answering ID 0, and the next try went on the connection that broke the protocol. Not
  checked: a response carrying edns-tcp-keepalive (§4.3.3, §5.5.2).
- D97 (amends D69; amended by D100, D101) DNSCrypt (draft-denis-dprive-dnscrypt, revision 11) is `dedens-dnscrypt`, sans-IO, for both classical
  systems: `0x0002` XChaCha20-Poly1305 (the draft's) and `0x0001` XSalsa20-Poly1305 (v2 of 2023, which the draft no
  longer specifies; the resolvers in the field still serve it, Quad9 both). Not here: the post-quantum system `0x0003`
  (D101), Anonymized DNSCrypt but its relay prefix (`relay_query`, D100), stamps (D102) and the exchange over a network. Nothing inside reads a clock or the randomness: `now` and a `CryptoRng` are
  arguments.
  The draft is cited by section name, as its numbers move between revisions; the archive holds revision 11 and the 2023
  text (`docs/rfc/list.md`, `coverage.md`). The crate has no `dnscrypt` Cargo feature: it is a library nothing else
  depends on yet, and the feature (off by default) belongs to the crates that use it, from step 10b. Its modules are
  private and every public item is at the crate's root, one path each.
  - Crypto: the ciphers are RustCrypto's `chacha20` (0.10.2, `xchacha` only), `salsa20` (0.11.0) and `poly1305`
    (0.9.1); X25519 is `x25519-dalek`'s `x25519` function (3.0.0, already in the tree for `hpke`, so no new X25519);
    Ed25519 and HMAC-SHA256 are `ring`'s (D71, D78). The box is NaCl's layout, written here once over both stream
    ciphers: the first 32 bytes of the keystream are the Poly1305 key, the message is XORed with the rest, the tag
    over the ciphertext is compared in constant time before anything is decrypted. The shared key is HSalsa20 (`0x0001`,
    as `crypto_box_beforenm`) or HChaCha20 (`0x0002`) of the X25519 output; an all-zero output (a small-order key) is
    refused. RustCrypto's XChaCha20 (a 32-bit counter) equals the draft's below 256 GiB, far above a packet.
    Rejected: `crypto_box` (0.9.1: ChaChaBox is the right layout, but it sits on the older `cipher` 0.4,
    `chacha20` 0.9, `salsa20` 0.10 and `x25519-dalek` 2, a second copy of each, with no check of a weak key); our own primitives (nothing to gain). `cargo tree -d` shows no duplicate of these crates and
    `cargo deny` passes.
  - Certificates: `Certificate` is a certificate whose signature was checked, so a value that exists is signed;
    `parse` and `from_txt` (the strings of a TXT RDATA joined, as the draft says) need the provider key, `sign` makes
    one for tests and servers. The signature is checked first, over the bytes as they are, before any field is read.
    The signed bytes are the draft's (the key, the client magic, the serial, the validity
    and the extensions: unknown extensions are kept and ignored); the es-version and the minor version are not signed
    and the minor one is not kept. A client magic of eight 0xFF, one that starts with seven zero bytes, and
    `PQResume` is refused (`ClientMagic`); a validity needs `start < end` and holds from `start` to `end` both
    included (`Validity`). A certificate of a system this crate lacks is skipped without reading its fields,
    whatever the length. `select` takes, among the valid ones, the best by the caller's `SystemPolicy` (the default
    prefers XChaCha20) and then the highest serial.
  - Packets: a query is the client magic, the client key, the half-nonce, the tag and the ciphertext (68 bytes of
    overhead), a response the resolver magic, the nonce of both halves, the tag and the ciphertext (48). The resolver
    nonce is never all zero (drawn again, 8 times at most, then `EncryptResponseError::ZeroNonce`), and a client reads
    the response only after the magic, the half it sent and that nonce, then the tag, the padding, the DNS message, its
    QR flag, its ID and its question (each failure has its own error, `ResponseError`). Packets are at most 4096 bytes,
    a response under 4096.
  - Padding (ISO/IEC 7816-4: 0x80, then zeros): a UDP query is padded to a multiple of 64 and to 256 bytes at least
    (`QueryPadding::udp`); a TCP query by 1 to 256 bytes drawn from the randomness, a multiple of 64 in all (`tcp`); the
    caller may give any length (`to`, raised to leave room for the 0x80, and cut at the longest plaintext a packet
    holds, 4028 bytes; the length is a floor, a multiple of 64 may leave a packet up to 63 bytes longer). A resolver's response padding is a function
    of the shared key and the client nonce (an HMAC, so a caller needs no randomness and the length repeats for a
    repeated query), 1 to 256 bytes, a multiple of 64 when the packet limit leaves room. A resolver accepts any padding
    that is well formed, not only its own rule. The two-byte length of TCP is the transport's, not ours.
  - Responses over UDP are at most the query packet's size (the amplification rule) and under 4096 bytes; a longer
    one is cut to fit by `Message::encode_truncated`, before it is padded, and never dropped (the draft's "never
    stay silent"). TC is set whenever the cut drops any record, also one of the additional section alone (the
    draft's MUST). A response the question alone does not fit is `EncryptResponseError::NoRoom`. The resolver's
    `decrypt_query` returns the plaintext without reading it as DNS: what to answer is the server's.
  - Secrets: the secret keys, the shared keys and the Poly1305 key block are `Zeroizing` and print as redacted;
    the `zeroize` features of `chacha20`, `salsa20` and `poly1305` wipe the cipher and authenticator state on drop.
    Not wiped: `ring`'s key schedule, the by-value copies of the secret key and of the X25519 output that go to
    `x25519` and to HSalsa20 or HChaCha20, the arrays the keys are copied into to build a cipher, the plaintexts,
    copies the allocator moved. No `unwrap`, `expect`, `as` or `unsafe` in non-test code.
  - Tests: every vector of the draft's "Appendix 2: DNSCrypt Test Vectors" and its negative cases (`tests/draft.rs`;
    case 2, bad padding, in the crate's unit tests (`src/tests.rs`), case 6, validity and serial, in `tests/certificate.rs`),
    certificates (`tests/certificate.rs`), round trips and the limits (`tests/exchange.rs`), and exchanges captured from
    Quad9 for both systems, which a resolver of the field answered (`tests/quad9.rs`, `testdata/dnscrypt/README.md`).
    The topic modules sit in `tests/tests.rs` (D162), not in a `tests/dnscrypt.rs`. Fuzz targets, both systems
    and seeded with those captures: `parse_dnscrypt_certificate`, `dnscrypt_decrypt` (no packet but ours is a
    response), `dnscrypt_unpad` (a message padded to any length is read back), `dnscrypt_tamper_query` and
    `dnscrypt_tamper_response` (an authentic packet is read, with one bit changed it is refused) and
    `dnscrypt_encrypt_response` (a packet fits its carrier, the client reads a response to its query, TC when
    records were left out). A padding the resolver refuses cannot be reached from a fuzz target, which holds no
    sealing key but the crate's: the unit tests of `padding` cover it. Bench: `docs/benchmarks.md`.
- D98 (amends D102; amended by D100, D101) The client asks a DNSCrypt resolver named by a stamp: `dedens @sdns://…`, `dedens_net::dnscrypt`
  and `Client::{exchange_dnscrypt, dnscrypt_certificates}`, behind the feature `dnscrypt` of `dedens-net` (off by
  default; it now pulls `dedens-dnscrypt`, `rand_core` and `zeroize`, where D102 said no dependency) and of `dedens`
  (`dnscrypt = ["dedens-net/dnscrypt"]`, which `just providers` builds with). Without it a stamp is a usage error.
  - Not a transport: DNSCrypt is an envelope. The sealed packet goes through the same UDP and TCP loop as any query
    (`Via::DnsCrypt` beside `Direct` and `Proxy` in `client.rs`), so the tries, the deadline, TC and `+tcp` are the
    plain ones; `Transport` gains no variant and the report says UDP or TCP, with the certificate in a `dnscrypt`
    object. Rejected: a `Transport::DnsCrypt` (the loop would be copied for a different payload).
  - One `Resolver` per stamp in the `Client` (`Resolvers`): the stamp, the provider key and name, the chosen
    certificate and its age. Certificates are asked in the clear, as a TXT query for the provider name at the stamp's
    address, over UDP and over TCP when UDP gets no answer or a truncated one (Quad9 and CleanBrowsing answer none
    over TCP, so TCP first would hang; OpenDNS and Comodo answer both), by the `Client`'s own exchange, so a
    forged certificate response is a forged response. Each is read with D97's `Certificate::from_txt`, so an
    unsigned or a forbidden one is skipped; the choice is D97's `select` with `Preferred`: among the valid ones the
    XChaCha20 system, then the highest serial. No valid one is `DnsCryptError::NoCertificate`, a resolver of a low
    order key `LowOrderKey`; a failed fetch is `Certificates`, the failure inside, so a silent resolver is exit 9 like
    any server and the other errors are as local as the plain ones (`is_local`).
  - Kept for an hour or until its validity ends, and dropped (`stale`) when the try shows it is no longer served:
    UDP silent (a resolver that rotated its key drops what it cannot open: the draft's "Negative Cases" says so, and
    a lost packet looks the same, so the try is paid once, then the fetch), a TCP connection closed with no response,
    a response that does not authenticate. The next try fetches again and the query is sent again; the time of the
    fetch is not in the exchange's round trip.
  - A fresh X25519 key and a fresh UDP source socket (so no port or key links queries) per query; no shared key is
    kept. The randomness is drawn before the sealing from `Io::random` (`Entropy`, moved from `odoh` to
    `dedens_net::entropy`, D79), so a failure of it cannot occur inside. A sealed query carries no DNS cookie (the
    packet is the resolver's, and the cookie would be sent inside the seal: nothing to protect it from). The first
    UDP query is padded to 256 bytes (D97's `QueryPadding::udp`); a TC response raises that floor by doubling, at
    most to 4096, for the next ones, and the query is asked again over TCP (padded 1 to 256 bytes, D97's `tcp`).
    The stamp's port, 443 when it has none; `-p` has no effect on a stamp.
  - `dedens`: a stamp refuses `+tls`, `+quic`, `+https`, `+coap`, `+odoh-proxy` and `+trace` (usage, exit 2), and a
    relay stamp (0x81: it names a relay, not a resolver; Anonymized DNSCrypt is step 13) and a stamp that does not
    read. `+dnscrypt-cert` lists the certificates (the system, the serial and the validity in UTC: human, `+short`
    and the JSON `dnscrypt.certificates`) instead of an answer, and needs a stamp server. The status line names the
    certificate used. Systems `0x0001` and `0x0002` are shown by their names, an unknown one is not reached (D97
    skips it).
  - Strict to the draft: a certificate whose client magic starts with seven zero bytes is refused (D97), so
    AdGuard's resolvers, whose certificates (system `0x0001`, signed by the stamp's key) carry eight zero bytes as
    their client magic, fail with "serves no usable certificate", checked on 2026-11-13 at `94.140.14.14:5443`;
    dnscrypt-proxy accepts them. Rejected: an exception for it (the rule is there for QUIC confusion on a shared
    port, and the draft states it as a MUST); AdGuard's stamps stay out of `providers.yaml`.
  - Checked live on 2026-11-13, `dedens @sdns://… example.com` over UDP and with `+tcp`, stamps of
    `dnscrypt-resolvers` `v3/public-resolvers.md`: Quad9 (`9.9.9.9:8443` and the unfiltered and ECS resolvers) offers
    `0x0001` serial 2026010501 and `0x0002` serial 2026010502, both valid 2026-01-05 to 2027-01-05, and `0x0002` is
    used; CleanBrowsing (`185.228.168.9:8443` and the adult and family ones) `0x0001` serial 202503; Comodo
    (`8.20.247.20:443`, `8.26.56.26:443`) `0x0001`, serials 10 to 12; OpenDNS (`208.67.220.220:443`, and
    FamilyShield) `0x0001`, serial 1780946721. `just providers` of that day: every DNSCrypt endpoint answers over UDP
    and TCP (OpenDNS with EDE 16, filtered by law where it ran, as its other endpoints).
  - Tests: `crates/dedens-net/tests/dnscrypt.rs`, a loopback resolver built from D97's resolver half, 13 cases (a
    sealed exchange over UDP, a key and a socket per query with the certificate kept, TCP all through, TC then TCP
    with the larger floor, truncated certificates and none over UDP asked over TCP, the highest valid serial, no
    valid certificate, a low-order key, a rotated certificate fetched after a silent try, a forged response, a closed
    TCP connection, a silent resolver); `apps/dedens/tests/dnscrypt.rs` (the command over UDP, TCP and as JSON, the
    list, the refusals, exit 9); the offline checks of `providers.yaml`; a fuzz seed for `parse_command_line`.
- D99 (amended by D100, D101, D208) `dedensd` is a DNSCrypt resolver and a client of DNSCrypt upstream servers, behind the feature `dnscrypt` of `dedensd`
  (off by default; it enables `dedens-net/dnscrypt` and pulls `dedens-dnscrypt`) and of `dedens-sim`. Without it
  `dnscrypt://`, the `dnscrypt` section and `sdns://` servers are config errors, and `dnscrypt-keygen` says so.
  - Listener: `dnscrypt://ADDR[:PORT]` in `listen` (port 443), UDP and TCP on one address, with the section
    `dnscrypt: {provider_name, secret_key, systems}`. `provider_name` starts with `2.dnscrypt-cert.` (the draft's
    "Certificates"); `secret_key` is the provider's Ed25519 seed, 64 hex digits, required, read as D115's (0600, group
    warned) by the code ODoH's key uses (`config/secret.rs`); `systems` is `xchacha20` and `xsalsa20` unless set, each
    once. Refused: a `dnscrypt://` listener with no section and a section with no listener, an unknown or repeated or
    empty system, a provider name that is no name, a `dnscrypt://` address on the IP and UDP or TCP port of another
    listener (`distinct_ports`: a plain address takes both, `tls://` TCP, `quic://`, `https://` and `coap://` UDP).
    One socket for two protocols is in `docs/TODECIDE.md`. The settings are fixed at start: a reload warns that a change
    takes a restart (as `odoh`'s), and the key is read once, as root, before the privileges drop, like ODoH's (D122).
    `dedensd dnscrypt-keygen --provider-name NAME --address ADDR[:PORT]` (always in the command line, so the man page
    does not vary with the build) prints `secret_key:` (a seed from `getrandom`, one the library accepts) and `stamp:`
    (a stamp of one XChaCha20 system, no properties set); `dedensd` logs the stamp it serves for each `dnscrypt://`
    address at start (the event `DNSCrypt`, field `stamp`: its address is the one written in the listener, a wildcard
    included, which the operator replaces by the public one). Read back by D102's parser in a test.
  - Keys (`dnscrypt/mod.rs`): one `Service` for every thread, a `Mutex<Arc<KeySet>>` swapped as a whole. A key pair
    (X25519, a client magic of the first eight bytes of its public key, a serial of its issue time) is made for each
    system every 12 hours (`ROTATION`: the draft says at most 24), its certificate valid from an hour before to 24
    hours after the making (`BACKDATE`, `VALIDITY`), so two are valid at any moment; a certificate query is answered
    with the newest of each system (TTL 600), every pair whose certificate is valid still opens queries (the draft's
    "Key Management": a client may hold a replaced certificate). A pair whose certificate ended is not used from the
    second after, and erased (`zeroize`, by the key types) when the last thread holding the set drops it: a thread that
    sees no packet holds it until the task that follows `refresh_at` takes the new set, so none longer than a pause.
    A failed draw of randomness keeps the current keys and tries again after a minute (`RETRY`). The time is the
    wall clock read once at start plus the `Io` clock's elapsed time (the monotonic clock stops in a suspend: a
    machine that slept serves the keys of its sleep until it takes the wall clock again at a restart), so that the
    simulation drives it (D182); rejected: the system time per query, which `dedens-sim` cannot move. The key for
    signing stays in the serving process: the draft's advice to keep it apart ("Key Management") is in
    `docs/TODECIDE.md`.
  - Serving (`serve/dnscrypt.rs`, not the plain loops: `just bench-dnsperf` needs Linux, so `udp.rs` and `tcp.rs`
    change only where their pieces are shared: `Codec`, the receive-error branch, visibility): a UDP loop on the
    `Io` seam and a TCP accept loop that is `tcp::accept` with the `Encrypted` codec, one packet per frame; concurrency
    limits, `Slots`, panics (D121), supervision and the answer to an upstream query are the plain listeners'.
    The access check comes first, for both actions (`Pipeline::silences`, D91, amended by D208: it is
    `Pipeline::denies` unless an authoritative stage answers every client): a denied address gets no answer and no
    decryption, not a sealed REFUSED, in UDP, at the TCP accept and for each message. A packet is for the key pair of
    its first eight bytes; with none it is a certificate query if it is a query for the provider name (TXT, IN, QR
    clear, one question), answered in the clear outside the pipeline, so with no rate limit (D113) but the access
    check, which over UDP D208 keeps even where zones answer every client: two certificates fit in under 512 bytes,
    as the test asserts; anything else, a tag that fails or a low-order key is dropped without a word,
    and so is a query that opens to no DNS message (`Query::read` fails), which the pipeline would answer FORMERR: the
    draft says "MUST be ignored" ("Client Queries Over UDP" and "Over TCP"). The decrypted
    query goes through the pipeline with the peer's address, as UDP or TCP by the carrier, and its reply is sealed within the
    carrier's budget (D97: for UDP, the query packet's length, with TC when records were left out); no randomness is
    no reply. An upstream answer arrives later and is sealed with the context of its query.
  - Shared keys: per thread, by (key pair, client public key), filled only from a packet whose tag verified, 1024 at
    most, cleared when full and at each new set (the draft: erase shared keys with the key). `docs/benchmarks.md`:
    a client keeping its key is served at 69,400 queries/s, one with a key per query at 20,200 (D97's 19 µs of X25519
    per query), plain UDP at 93,500 on one thread.
  - Stats (D48): `dedensd_dnscrypt_queries_total{system, result}`, system `xchacha20`, `xsalsa20`, `xwing` (D101) or `none` (no key
    pair opened the packet: unknown magic, denied), result `answered` or `dropped`; counted by a value that follows the
    query (`Tally`) so that a panic or an unanswered upstream query counts as dropped. A certificate answer is not counted.
  - Upstream: `Via::Dnscrypt(Arc<str>)` in `dedens-server` holds the canonical text of the `sdns://` stamp (the
    stamp's address is the server's), validated when the config is read (a resolver stamp only: a relay stamp is
    refused, as D98 does) and parsed again where the query is sent, as an HTTPS path is; `dedens-server` stays free of
    network code and of D102's stamp type, which sits in `dedens-net`. `apps/dedensd/src/serve/upstream.rs` asks it with
    `Client::exchange_dnscrypt` (D98): the transport is the plain one of the client's query (UDP, TCP after TC or when
    the client came over TCP). Rejected: `dedens-server` depending on `dedens-net`, and a stamp crate of its own (churn
    over D102's tests, fuzz target and coverage for one text).
  - Tests: `apps/dedensd/tests/dnscrypt.rs` (the real client of D98 over UDP and TCP, both systems alone and together, TC
    over UDP and the whole answer over TCP, a denied address and a packet that does not open, silence, certificates in
    the clear, the stamp of `dnscrypt-keygen` read by D102's parser and equal to the logged one, a key file readable by
    others, a forward stage asking a second `dedensd` by stamp); `dnscrypt/tests.rs` and `config/` (rotation and
    expiry arithmetic, the certificate answer, the key file, the refused values); `crates/dedens-sim/tests/serving.rs`
    `dnscrypt::keys_rotate_and_expired_keys_are_dropped` (simulated time: a client holding the old certificate is
    answered 13 hours in, its query is dropped at 25 hours, the new key answers); a seed of `read_config`
    (`fuzz/seeds/dnscrypt.yaml`, D181).
  - Not covered: a failed draw on rotation (the `Io` of the simulation draws always) and the withdrawal of a compromised
    key (an operator replaces the seed and restarts). Anonymized DNSCrypt relays are a later step; PQ is D101.
  - Checked live on 2026-11-13: `dnscrypt-proxy` 2.1.20 (macOS arm64, from its release) with the stamp `dedensd`
    logged for `127.0.0.1:8443` reported `OK (DNSCrypt)` and gave answers over UDP and TCP (it prints "should upgrade to
    XChaCha20" while reading the `0x0001` certificate, and then keeps the `0x0002` one, as serials are equal); a
    `dedensd` forwarding by stamp to Quad9 (`9.9.9.9:8443`, the stamp of `docs/providers/providers.yaml`) answered `example.com` over UDP
    in 41 ms and over TCP.
- D100 (amends D97, D98, D99, D102; amended by D101) The client and `dedensd` ask a DNSCrypt resolver through an Anonymized DNSCrypt relay
  (draft-denis-dprive-dnscrypt-11, "Anonymized DNSCrypt"), so that the resolver sees the relay's address, not the
  client's: `dedens @sdns://… +dnscrypt-relay=RELAY` and `relays: [RELAY, …]` in a forward stage, in the feature
  `dnscrypt` as D98 and D99 are. A RELAY is a relay stamp (`sdns://gQ…`, 0x81) or an address `ADDR[:port]` (443 unless
  set), which is the same relay: `dedens_net::stamp::Relay` gains `FromStr` for both, and refuses a resolver's stamp.
  - The prefix is sans-IO: `dedens_dnscrypt::relay_query(target, inner)` writes the ten magic bytes (`ff`×8, `00 00`),
    the 16-byte IPv6 address (IPv4 mapped), the big-endian port and the inner packet, for the certificate query and the
    sealed ones alike; tested against the draft's example (192.0.2.1:443). A TCP packet is framed by the usual
    length, which covers the prefix.
  - A hop, not a transport (as D98): the same UDP and TCP loop, so `+tcp`, TC and the tries are the plain ones; the
    packets go to the relay's address and the response is read as the resolver's. `Resolvers` keys a `Resolver` by
    stamp and relays, so the same stamp asked direct and through a relay does not share certificates.
  - What a relay does shapes the sizes. It forwards the inner packet over UDP whatever the client used, and drops a
    response larger than the inner packet (the reference relay, `encrypted-dns-server`, `anonymized_dns.rs`). So the
    certificate query is padded with the EDNS padding option (RFC 7830) to 1200 bytes over UDP (room for both
    certificates), and over TCP, tried when UDP is silent or truncated, to 4096 bytes, the draft's largest; a sealed query
    over TCP is padded to a 4096-byte packet (4028 bytes of plaintext, 2940 for a PQ one: D101's ciphertext),
    over UDP as D98 does: the draft's "Relay Behavior" and `dnscrypt-proxy` (`minRelayedQuerySize`) pad to 4096 too, and a `dedensd`
    resolver reads a query so large whole (D49). A truncated
    answer raises the padding target and goes again over TCP as D98's does. A certificate response is accepted when
    its ID, QR and question are those of the query (the relay checked the rest: a TXT for a name that starts
    `2.dnscrypt-cert.`, which a stamp with another provider name cannot pass: no relay can serve it, and the
    command says so as it says any missing response).
  - Which relay: drawn at random for each query from the two bytes of the `Io`'s randomness (`Resolver::pick`), except the
    one that failed last (a silent or closed packet, a certificate fetch with no answer), which the next picks skip
    until another fails (a certificate fetch after a silent query must not pick it again: with two relays and one down
    one query in eight would otherwise fail its three tries); with one relay it is the one asked again. Rejected:
    round-robin (state shared by the queries for no gain), a relay for each server (one list for the stage is what an
    operator keeps), and a health table (a relay that is down is skipped as long as another carries, with no timer to
    bring it back; a table would need one).
  - No fallback direct. A relay that does not answer is no response (exit 9 in `dedens`, SERVFAIL for a client of
    `dedensd`): going direct would hand the resolver the address the relay hides. Rejected: a fallback behind an option
    (a way to leak, with no use in a test).
  - `dedens`: `+dnscrypt-relay=RELAY` goes with a stamp, with no other transport and no `+trace`, found in the three
    places D98 names (`args.rs`, `run/server.rs`, `run/mod.rs`); `Options::dnscrypt_relay` in `dedens-scenario`; a
    bad relay is a usage error (exit 2); the man page is regenerated. `+dnscrypt-cert` goes through the relay too.
  - `dedensd`: `relays: [RELAY, …]` of a forward stage applies to every `sdns://` server of the stage and is refused
    when the stage has none (a setting that does nothing is a mistake), or in a build without the feature. Held as
    canonical stamp texts: `Via::Dnscrypt { stamp, relays }` in `dedens-server` (D99's `Via::Dnscrypt(Arc<str>)`
    gains the list; the crate stays free of `dedens-net`), parsed again where the query is sent
    (`Client::exchange_dnscrypt_via`).
  - Tests: `crates/dedens-dnscrypt/tests/anonymized.rs` (the draft's example, IPv6); `crates/dedens-net/tests/dnscrypt.rs`
    (a loopback relay written in the test: the prefix byte for byte on every packet, certificates and queries over UDP
    and TCP, the padded sizes, a truncated answer asked again larger, a failed relay skipped, a silent relay with no
    direct query), `stamps.rs` (the relay's text forms); `apps/dedens/tests/dnscrypt.rs` and
    `apps/dedensd/tests/dnscrypt.rs` through `dedens_testkit::relay::Relay` (UDP and TCP, the counts it saw, the
    refusals); `fuzz/` parses a relay text in `parse_dns_stamp`, seeds for the command line and `relays`
    (`fuzz/seeds/dnscrypt.yaml`, D181).
  - Not covered: relay chains (the draft allows one hop). PQ through a relay is D101's.
  - Checked live on 2026-11-13 (`dedens` built with `dnscrypt`): Quad9 (`9.9.9.9:8443`, the stamp of
    `docs/providers/providers.yaml`) through CryptoStorm's `anon-cs-fr` relay (`sdns://gRExNjMuMTcyLjM0LjU2OjQ0Mw`, from
    `v3/relays.md` of dnscrypt-resolvers), another operator, answered `example.com` over UDP in 14 ms and over TCP in
    24 ms, and `+dnscrypt-cert` listed both certificates through it; through `anon-cryptids-relay`
    (`sdns://gRE3NS4xMTkuMTQ0LjA6ODQ0Mw`) in 237 ms; with `9.9.9.9`, no relay, as the relay, exit 9 and no response.
- D101 (amends D97, D98, D99, D100) PQDNSCrypt, the draft's X-Wing system `0x0003` and its resumption tickets (draft-denis-dprive-dnscrypt
  revision 11, "Post-Quantum Key Exchange (PQDNSCrypt)"), in `dedens-dnscrypt`, the client of D98 and `dedensd` of D99.
  The system is off in `dedensd` unless the operator lists `pq` in `systems`; in the client it is chosen when a
  resolver offers it. D97's "not here" for `0x0003` no longer holds.
  - Crypto: the KEM is the `x-wing` crate (0.1.1, RustCrypto, on `ml-kem` 0.3 and `x25519-dalek` 3, `zeroize` feature,
    no default features); the KDF is `ring`'s HKDF-SHA256, the AEAD D97's XChaCha20-Poly1305 box. **Neither `x-wing` nor
    `ml-kem` has been independently audited** (both READMEs say so) and `x-wing` implements X-Wing draft 06, where the
    DNSCrypt draft cites revision 10 (`docs/rfc/archive/draft-connolly-cfrg-xwing-kem-10.txt`): what pins it is that it
    reproduces every vector of the DNSCrypt draft's Appendix 3 (resolver key, ciphertext, KEM output, the shared key,
    the whole 1220-byte query), so the two agree on the bytes that matter here. Rejected: `aws-lc-rs` ML-KEM-768 (it
    takes no encapsulation seed, so the client's side of the vectors cannot run, and the X-Wing combiner and the
    SHAKE256 key expansion would be ours, a hand-made construction in place of a crate's), and a combiner of our own
    over `ml-kem` (the same). The
    reviewer's choice if an audited ML-KEM is required: the swap is `src/xwing.rs`, 100 lines, the rest of the crate sees
    `XWingPublicKey`, `XWingSecretKey` and 32-byte secrets. No `unsafe`, and the secret key and the shared secrets are
    `Zeroizing`. `cargo deny` passes; the crates added are `x-wing`, `ml-kem`, `module-lattice`, `kem`, `sha3`,
    `keccak`, `shake` and `sponge-cursor`, all MIT or Apache-2.0.
  - Certificates: `CertificateBody` holds a `ResolverPublicKey` (`XSalsa20`, `XChaCha20` or `XWing`) instead of a
    system and a 32-byte key, so a PQ certificate cannot hold a short key and a classical one a long one. A PQ
    certificate's extensions are exactly the draft's 12-byte `PQD` profile: `sign` writes them, `parse` refuses a
    certificate whose profile differs (`CertificateError::PqProfile`), as the draft's negative cases 1 and 2 ask. The
    es-version on the wire and the signed lengths are the one profile; `select` ranks `0x0003` over `0x0002` over
    `0x0001` under `SystemPolicy::Preferred` and keeps only `0x0003` under `SystemPolicy::Only(EncryptionSystem::XWing)`.
    The `<protocol-minor-version>`, outside the signature, is kept (`Certificate::minor_version`, D97 dropped it) because the draft's `<cert-context>`
    holds the certificate's own: client and resolver derive the key with the bytes the certificate carries (`00 01` works as `00 00`), as `dnscrypt-proxy` and `encrypted-dns-server` do.
  - Downgrade (draft "PQ Downgrade Protection"): a stamp has no flag for it (the stamps' properties name none), so the client's `Options::dnscrypt.pq` (`+dnscrypt-pq`) is the provisioned knowledge: it takes only a
    PQ certificate, and a resolver that offers none is an error, never a classical exchange. Without it the client
    prefers PQ when it is offered and falls back when it is not, as the draft lets a client with no knowledge do. A kept
    certificate is dropped when the policy no longer allows its system.
  - Packets: a PQ query is D97's with the 1120-byte ciphertext where the client key was (no 256-byte floor: the draft
    exempts it, `QueryPadding::udp(len, 0)`; 1220 bytes for the vectors' 33-byte question); `ClientSession::xwing` makes a
    fresh encapsulation, so each query has a new key, and the resolver's `decrypt_query` decapsulates, with implicit
    rejection (a tampered ciphertext gives another key and the same dropped packet). A PQ response always starts with
    the two-byte control length and the control field (empty without a ticket), inside the padding; a control field of
    an unknown magic or version is skipped, a malformed `PQDR` v1 one is `ResponseError::Control`. Over UDP the ticket is
    withheld, the control length set to 0, when the response would no longer fit, before anything is truncated.
  - Tickets (`TicketKeys`, `Ticket`, `Resumption`): the draft's, byte for byte (the 130-byte ticket of the vectors is
    reproduced). The resolver issues one in the response to a full PQ query, `lifetime` seconds from `now`, cut at
    the end of the certificate; a resumed query is opened by the key id (the current key or the previous one), then
    checked against the current certificate (es-version, client magic, serial, end of validity, hash of the
    extensions: `QueryError::TicketContext`) and the clock (`TicketExpired`); every failure is a dropped packet, the
    client then asks again with a ciphertext. The resumed key is derived from the resume secret, the resumed client nonce
    and the ticket's hash, so no two resumed queries share a key (a nonce the client must not repeat: it draws it
    anew). A resumed response can bring a renewed ticket, issued from the resumed key by the same formula.
  - Client (D98): `+dnscrypt-resume` (`Options::dnscrypt.resume`, off by default: a ticket links the queries of a
    client, the draft's unlinkability note) keeps the ticket of the last PQ response in the resolver's state and uses it
    while it is for the certificate in use (the same client magic and end of validity, which the resolver binds the ticket
    to; a serial can stay when a provider rotates its keys) and not expired (the
    lifetime from receipt, on the clock of the exchanges, `Io::now`, capped by the certificate's end); a renewed ticket
    replaces it; a resumed query that gets no answer drops the ticket, so the retry is a full query, as a ticket that
    cannot be sealed under is dropped (one too large for a resumed query's packet to fit, which `dnscrypt-proxy` ignores
    too, is never kept). The response says whether the query was resumed (`CertificateInfo::resumed`). A network change is not seen (no socket is kept: `dedens` is one process, and the exchange is
    over a fresh source port): the lifetime bounds a ticket's use. The certificate query is a TXT query padded with
    EDNS Padding to 3072 bytes (two classical and two PQ certificates, the draft's §11.3 "Certificate Retrieval
    Amplification"), UDP first, TCP when the answer is truncated or missing; the entropy buffer of the exchange grew from 64 to 96 bytes for the
    encapsulation's 64.
  - `dedensd` (D99): `systems` takes `pq` (`SystemFile::Pq`); a PQ certificate and its X-Wing key are made at each
    rotation like the others (12 hours, valid 24, backdated an hour). The ticket key is made at each rotation too,
    random, kept in memory only (a restart ends all tickets: clients fall back to a ciphertext after one lost query);
    the previous key is kept while its tickets can live, `TICKET_LIFETIME` = 600 seconds, a constant (as
    `encrypted-dns-server`'s default): shorter than the certificate and the key, as the draft demands. A ticket is issued in the
    response to every full PQ query and renewed in the response to a resumed query whose ticket has less than half its
    life left. A PQ certificate goes in a UDP certificate answer only when the answer is not longer than the query,
    otherwise the answer holds the classical certificates with TC set, and over TCP every certificate is sent. A
    packet is resumed when it starts with `PQResume`; the access check stands before any decapsulation (D91), but
    D113's rate limit does not (it is a pipeline stage, after the query is opened), so a full query pays a budget first
    (the draft's "Resumption Considerations": "A resolver SHOULD rate-limit decapsulation of queries that carry a
    ciphertext and prioritize valid resumed traffic under load"): D117's `Budgets`, as the ODoH target's
    (D94), one unit a decapsulation, 101 µs, shared by all threads (a table per thread would give a client the budget of
    each thread its packets reach): a client network (a /24 or /48; a UDP source, which can be spoofed, has a bucket
    apart from a TCP one) 250 a second, 500 at once, all clients 2500 a second, 5000 at once, a quarter of a core,
    constants. A source on the rate limit's exempt list (D113) pays no network unit and the global one still. A packet
    over a budget is dropped unopened and counted, `dedensd_dnscrypt_limited_total{budget}` (`client` or `global`) and
    as `dropped` of system `xwing`, as a decapsulation that fails is; a resumed query (1.7 µs) and a classical one
    (0.5 µs with a shared key) pay nothing. While an attacker spends the global budget with junk, honest full
    queries are dropped too and clients ask again (a ticket in hand skips it): the cost of the bound. Tally name `xwing`.
  - Tests: `crates/dedens-dnscrypt/tests/pq.rs`, every vector of the draft's "PQ Test Vector Structure" from
    `testdata/dnscrypt/draft-pq-vectors.json` (the certificate, the full query, the ticket and the control field, the
    response, the resumed query and response) and negative cases 1 to 8, a ticket refused from its expiry on, the X-Wing
    draft's own three vectors (`testdata/dnscrypt/xwing-vectors.json`); `dedens-net` (`tests/dnscrypt.rs`: PQ chosen,
    a fresh ciphertext per query, `+dnscrypt-pq` against a classical resolver, resumption and its fallback, no ticket
    unless asked, a ticket expiring on a skewed clock, a ticket bound by client magic and validity); `apps/dedensd/tests/dnscrypt.rs` and `apps/dedens/tests/dnscrypt.rs` (the client against `dedensd` and
    a loopback resolver, over UDP and TCP, full and resumed); `dnscrypt/tests.rs` (the UDP certificate rule, the ticket
    key rotation, the decapsulation budgets) and `serve/dnscrypt.rs` (a flood of junk ciphertexts cut, an idle thread
    letting go of retired key sets); `crates/dedens-sim/tests/serving.rs` `dnscrypt::tickets_resume_for_ten_minutes_across_a_rotation`
    (simulated time: a ticket lives its 600 seconds, is renewed at half life, dies at expiry, and survives one rotation).
    Fuzz targets: the PQ exchange joins the existing six (`dnscrypt_decrypt`, `dnscrypt_unpad`, `dnscrypt_tamper_*`,
    `dnscrypt_encrypt_response`, `parse_dnscrypt_certificate`), and two are new, `dnscrypt_ticket` (arbitrary bytes as a
    resumed query are refused; the client's own is read, with one bit changed is not) and `dnscrypt_control` (the
    control-field parser; issued tickets read back as made). The fuzz crate builds every dependency optimized in the dev
    profile, as a decapsulation is slow unoptimized (as is generic cipher code instantiated in `dedens-dnscrypt`).
  - Bench (`docs/benchmarks.md`): a PQ query costs the client 68 µs and the resolver 101 µs, against 40 and 21 µs for
    X25519 (one run, on a loaded machine); a resumed query 1.1 and 1.7 µs. The 1220-byte query and the 1320-byte certificate
    are the price on the wire; a resumed query is 424 bytes and its response 112 without a ticket.
  - Checked live on 2026-11-13: `encrypted-dns-server` 0.9.22 (the draft's author's, built from `master`, `pq_enabled`)
    on `127.0.0.1:8443`, no public resolver listing `0x0003` in `public-resolvers.md`: `dedens @sdns://… +dnscrypt-cert` lists both
    certificates (the padded UDP query brought the PQ one), a default query chose `X-Wing-XChaCha20Poly1305` over UDP
    and TCP, and with `--repeat 20 +dnscrypt-pq +dnscrypt-resume` the server logged 19 resumed queries accepted without
    decapsulation and one full one (p50 0.5 ms against 3.9 ms for 20 full queries, the server answering from its cache).
    `dedensd` with `systems: [xchacha20, pq]` served the same client over UDP and TCP, full and resumed.
  - Not covered: tickets surviving a `dedensd` restart (the ticket key is kept in
    memory, `docs/TODECIDE.md`), the decapsulation budgets as settings (`docs/TODECIDE.md`), and the network-change
    rule of the ticket (above). Reviewer: the choice of the KEM crate, the ticket and control-field parsing and
    the order a resumed query is checked are the places a mistake would matter.
- D190 (amends D27; builds on D31, D47, D50, D108, D184; amended by D196, D197, D199, D233) The client's authoritative mode
  (`dedens_net::authoritative::Authoritative`, per thread), for the recursive resolver: one query to one of the
  thousands of servers it asks, with RFC 5452's defences and bounded resources.
  - Ports (RFC 5452 §9.2, §10): each query over UDP binds a socket of its own to a port drawn by `Io::random` from
    1024-65535, each as likely, connected to the server (a datagram from another address or port never reaches
    it), closed on the response, the move to TCP or the deadline. Drawn again on `AddrInUse` up to 8 times (BIND
    6, Unbound 10000); any other bind error, as a port Windows reserves or SELinux denies, fails the query: only
    a port in use says another would do, and Unbound draws again on that alone. Not port 0: the kernel draws from
    its ephemeral range, 28232 ports on Linux, 16384 on macOS, and how well depends on the system; drawn here, the
    range is the same everywhere and a test sees each port. Unbound draws from 1024-65535 too, without the ports
    IANA assigned (`util/config_file.c:init_outgoing_availports`); BIND from the system's range
    (`lib/dns/dispatch.c:setup_socket`).
  - Not D50's pools: a pool keeps up to 256 sockets per server for the life of the client, thousands of descriptors
    over the servers a resolver meets, and each kept port is known to whoever saw one query: ID and socket give 24
    bits a forger has to guess, a fresh port about 32.
  - One deadline per query, given by the caller: the wait for a socket, the UDP exchange and its fallbacks (TCP,
    no EDNS, a fresh cookie, the `0x20` fallback) all end by it, so the worst case is the deadline (but a query
    moved to TCP: `TCP_TIMEOUT` at least, D196). One send: retrying, maybe another server, is the caller's. A
    query moved to TCP that times out there fails `ServerError::TcpTimedOut`, not `TimedOut`: the server answered
    over UDP, its timeout there not to back off (D197).
  - The server's time starts at the send, as Unbound starts a server's timer once the query leaves its pending
    list (`services/outside_network.c`): a wait of ours, for a UDP socket or a TCP connection, that leaves less
    than `SERVER_FLOOR` (50 ms, Unbound's least server timeout, `RTT_MIN_TIMEOUT`, `util/rtt.c`) before the
    deadline fails `LocalError::NoSocket` or `TcpBusy`, so that local queueing never turns into a server's
    timeout and its backoff (D194). Rejected: telling the time the server had beside the timeout, which
    every caller would have to subtract.
  - TCP waits, per pool: the queries waiting for room queue in the order they came, as Unbound's
    `tcp_wait_first`; room wakes the first, which looks and wakes the next, and a query coming meanwhile queues
    behind them. Room coming while those woken have yet to look, a query ending or a retired connection closing,
    sets `missed`: once the last woken has looked, the line is woken again from the first, which may have looked
    before it. A query timing out closes its connection only once the connection was silent for `tcp::STALLED`
    (376 ms, Unbound's timeout for a server it knows nothing of, `UNKNOWN_SERVER_NICENESS`), from the send of its
    oldest query unanswered, those that stopped waiting included, or its last response, the later: a shorter
    budget tells nothing of a server other queries share the connection with, where Unbound closes on any timeout
    (`outnet_tcptimer`). Counted from the oldest query, not the one timing out: queries with deadlines under
    376 ms (D194's retransmission timeout), each sent after the last timed out, would keep a dead connection
    open, each send putting off its idle timeout too. The forwarder's pools follow the rule too, where D27 closed
    a connection with nothing read since the send of the query timing out: one `TcpPool`, one rule. A forwarder's
    query times out after its whole try, 5 s by default, so a close needs a query unanswered for seconds and
    376 ms with nothing read; a live server dropping one query then costs a new connection, the queries on the
    old one sent once more on it (D27), where Unbound closes on any timeout, forward zones included. An idle connection closed for a new one is not counted: no query holds it, and it closes as
    it drops. Accepted risk, as Unbound: no bound per zone, so servers answering TC then stalling
    over TCP, 32 addresses of one attacker (cheap in IPv6), hold every connection until their queries' deadlines.
  - Bounds, per thread: `Limits::sockets` 1024 UDP sockets (D47's upstream queries in flight; Unbound opens 4096,
    `outgoing-range`), a query past them waiting for one until its deadline, as Unbound's queue; `Limits::tcp` 32
    TCP connections (Unbound 10, `outgoing-num-tcp`), 4 to a server (a server asking for one query per connection
    by a keepalive of 0, RFC 7828 §3.2.2, holds no more), past them the one idle longest closes, or the query waits
    for one until its deadline, as Unbound's (`outnet->tcp_wait_first`, `services/outside_network.c:903-951`). A
    connection counts until it closes, those replaced while a query waits on them included. It closes after 10 s
    idle, as D27's (Unbound 60 s, `tcp-reuse-timeout`). `Limits::cookies` 4096 pairs.
  - Descriptors: a thread holds 1024 + 32 = 1056 at most, so `threads × 1056` plus the listeners and the cache
    files. The soft limit is 1024 on most Linux systems and 256 on macOS, under one thread's: `dedensd` raises its
    soft `RLIMIT_NOFILE` to the hard limit at start once the recursive mode is wired (step 08), as BIND
    (`bin/named/os.c:named_os_adjustnofile`) and Unbound (`daemon/unbound.c:checkrlimits`) do; the systemd unit's
    `LimitNOFILE=524288` (D156) holds 496 threads. The defaults stay: lowered to fit 256, a thread would hold a
    fifth of D47's queries in flight. Nothing here touches the limit; a bind past it fails the query,
    `LocalError::Bind`.
  - The query: random ID, RD clear, EDNS of 1232 bytes (DNS flag day 2020) with DO, a cookie, and `0x20` on (D184).
    Over TCP from the start (`Quirks::tcp`), neither `0x20` nor a cookie: an off-path forger cannot answer over
    TCP, and the handshake proves the source.
  - Moves to TCP, told by `Response::moved`: TC (RFC 7766 §5), BADCOOKIE twice (D27), and a case mismatch. Only
    BADCOOKIE marks the server `Quirks::tcp`: TC tells the answer was large, not that the server wants TCP, and
    neither Unbound (a per-query fallback, `services/outside_network.c:3525-3536`) nor BIND (`server { tcp-only }`
    is configuration) keeps a mark from it.
  - `0x20` fallback (draft-vixie-dnsext-dns0x20 §6.3: one a forger cannot force): `CaseMismatch::Tcp` of the
    exchange. A UDP response matching the query but for the case of its question, its cookie checked (one place
    checks header, case and cookie), sends the query again over TCP (RFC 5452 §9.3), the same letters in the same
    case, its response taken whatever its case. Only that TCP response, which an off-path forger cannot send,
    marks the server `Quirks::no_case`, and only when it holds the question (a FORMERR without one tells nothing,
    D114). A forged mismatch, of any rcode or TC, costs a TCP query and turns nothing off. The forwarder keeps
    `CaseMismatch::Drop` (D184). Rejected: Unbound's `use-caps-for-id` fallback (D184 says why), and a mark from
    a cookie-verified UDP exchange (a forger that read the server cookie is on the path, where `0x20` protects
    nothing anyway, but the rule is shorter with TCP alone).
  - EDNS (RFC 6891 §7): `Quirks::edns` is `Supported` once a response holds OPT, and `Unsupported { rejected,
    answered }` only when the query without EDNS, after FORMERR or NOTIMP, got NOERROR, NXDOMAIN or YXDOMAIN: a
    SERVFAIL or REFUSED then does not say EDNS was the trouble. Unbound marks a server so only for a query that
    does not want DNSSEC (`services/outside_network.c:3483-3505`, `if(!sq->want_dnssec)`): the mark is told, and
    whether a validating resolver keeps it is its infra cache's (D194). A server told `Supported` is asked
    without the fallback (`Options::edns_fallback` off): a FORMERR without OPT, as a forger may send, is the
    response, EDNS and DO kept, as Unbound's `edns_lame_known`.
  - Socket errors: an error of the UDP socket's send or receive may come of an ICMP error, which anyone knowing
    the port can send, and Linux reports many as hard errors on a connected socket: of ICMPv4, ECONNREFUSED,
    EHOSTUNREACH (filtered or prohibited among them), ENETUNREACH, ENOPROTOOPT, EHOSTDOWN, ENONET, EMSGSIZE and
    EPROTO (`icmp_err_convert`, `__udp4_lib_err`); of ICMPv6, ECONNREFUSED, EACCES (prohibited), EMSGSIZE and
    EPROTO (`icmpv6_err_convert`, `__udp6_lib_err`); with `IP_RECVERR`, not set, the soft ones too, EOPNOTSUPP
    among them. So none ends the query but those of ours, an allow-list: no memory or buffer (OutOfMemory,
    ENOBUFS), EBADF or EINVAL, bugs, and EPERM, a send a firewall of ours denied (a netfilter DROP on output), told from ICMP's
    EACCES of the same kind by its raw errno; any other waits on to the deadline, as Unbound's on any error
    (`util/netevent.c:comm_point_udp_callback`), and comes back beside the timeout only,
    `ServerError::Unreachable`. Any error of the wait for the socket to be readable is ours: an error on the
    socket makes it readable and fails the receive, so the wait failing is its registration, ENOMEM or ENOSPC.
    A query too long for TCP is ours, `LocalError::TooLong`.
  - A host without the server's address family (a host booted with `ipv6.disable=1` binding `[::]`: EAFNOSUPPORT;
    EADDRNOTAVAIL on a UDP bind or connect, no address of that family to send from) cannot reach the server, as with
    no route: `ServerError::Unreachable { sends: 0 }`, not `LocalError::Bind`, and not ours (`authoritative::no_family`,
    checked beside `local_io` for a UDP connect). The infra cache then records the server as
    unreachable and IPv4 servers are preferred, and no `Resolution::failed_here`, so RFC 9520's holds go on (D194,
    D199). The bind is not drawn again: no port would do better. The other bind errors stay `LocalError::Bind`. A TCP
    connect is told so by EAFNOSUPPORT only (`ServerError::Tcp(TcpError::Connect)`, the server's, as any TCP failure;
    a failure shared by the queries waiting on one connection keeps its errno, `TcpError::copy`): its EADDRNOTAVAIL is
    above all the ephemeral ports of the 4-tuple exhausted, a failure of the host under load, so it stays `LocalError::Socket`, ours, with `failed_here` set, as the stub client's `is_local` has it. A host without
    the family never reaches that arm: its UDP bind fails first.
  - Errors: `AuthoritativeError::Local` (randomness, no socket or TCP connection free before the deadline, a
    bind but of the server's family missing, a socket error of ours, the encoding) is not the server's fault, `AuthoritativeError::Server` (timeout,
    forged responses, unreachable, a TCP failure) is: the caller's server selection counts the second only.
  - What a server shows, `Quirks { edns, no_case, tcp }`, goes back in `Answer` and comes in with the next query:
    the infra cache keeps it, and its marks expire with its entry; nothing here remembers a server. Counters of
    the waits timed out, `TcpBusy` and the ports exhausted are step 08's.
  - Cookies (RFC 7873 §5.1, §5.3): a table of 4096 pairs of source address and server, the one used longest ago
    going first (`cookies::Jar`), about 400 KiB; the forwarding client's table is the same now, where D27 kept each
    pair for the life of the client. A pair is the source address without its port (§4.1), so the fresh ports
    keep the cookie of the server.
    Unbound sends none to upstreams; BIND keeps them per server address (`lib/dns/adb.c:dns_adb_setcookie`).
  - Tests: `crates/dedens-net/tests/authoritative.rs`, on `testdata/recursion/` (D188), `ns1.google.com`'s answer
    and `a.gtld-servers.net`'s referral as the forger's: 1000 queries from 1000 ports, none twice in a row, each
    block of 1024 hit; a response from another port dropped; a forged referral, FORMERR or TC with the case
    changed moving to TCP with nothing given up, a lowercasing server marked over TCP and asked without `0x20`
    next; ICMP errors, EACCES, EPROTO, EMSGSIZE and EOPNOTSUPP among them, waited out on a send and a receive,
    through the `Io` seam and on a closed port, EPERM on a send and any error of the wait ours; EDNS marked only
    after NOERROR, kept for a server known to do it; TC to TCP unmarked, BADCOOKIE twice marked; 4 sockets of 4
    for 16 queries, a socket wait ending at the deadline, a wait for a socket or a TCP connection leaving less than `SERVER_FLOOR` ours, a dropped query giving its socket
    back; a TCP query waiting for the connection of 1; a deadline past the 5 s an exchange waits by default kept;
    a send, a receive, a UDP or a TCP connect failing the server's, but for want of ours; a bind or a connect
    failing for want of the address family (EAFNOSUPPORT, EADDRNOTAVAIL) the server's, the bind not drawn again, a TCP
    connect's EAFNOSUPPORT the server's and its EADDRNOTAVAIL ours.
    `tests/tcp.rs`: a replaced connection counted until it closes, a query timing out short of `STALLED` keeping
    its connection, short timeouts one after the other closing a silent one, a response after the oldest query
    unanswered keeping it, waiters taking room in the order they came, a retired connection closing during a hand-off waking the line again.
- D233 (amends D51, D190; builds on D201) The sockets of D190's queries stay on `io_uring`: compio creates and
  binds each on the ring and sends its query there, as the serving thread's other work (D51). Measured on D201's
  bench machine (`docs/benchmarks.md` "The recurse transport on plain syscalls"), `recurse` at 1 core and the
  common rate, A/B of 10 rounds: the socket made and bound by `socket` and `bind`, its query sent by `send`, moves
  the kernel's instructions a query +0.7% (+0.1% with the send left on the ring) and the CPU a query +2.5%
  (-0.6%), within the A/B's 4%; the user instructions fall 10% (6%), the system time grows as much. A miss's
  kernel time is the socket's own work, which a syscall does not cut, and the bar to keep the change was 10%
  fewer kernel instructions with the CPU past the noise. Left: fewer sockets, which D190 rejects (a kept port
  is known to whoever saw a query through it).
- D238 (amends D47, D60) Every TLS client offers the post-quantum hybrid X25519MLKEM768
  (draft-ietf-tls-ecdhe-mlkem-05, group `0x11EC`); `dedensd` takes it only from a client listing no X25519.
  `dedens_net::tls::provider` is rustls' ring provider, which rustls 0.23.48 deprecates for want of it, rebuilt
  from its public parts: ring's cipher suites, randomness and key loading, and rustls-webpki's ring signature
  algorithms, the list rustls keeps private (a test compares it with the deprecated provider's, the one call left). `tls::X25519MLKEM768` follows the draft's §4: ML-KEM-768 of the
  `ml-kem` crate (D101's version, with `alloc` so the key is built in its box, its randomness drawn from the
  provider), X25519 rustls' ring group, a share of a wrong length, an encapsulation key failing FIPS 203's check
  or an all-zero X25519 secret refused; a tampered ciphertext gives another secret (implicit rejection). Our
  copies of the seed and key are wiped; those `ml-kem` makes on the stack are not (Rust has no way to).
  - A client offers the hybrid, X25519, P-256, and sends shares of the first two with one X25519 key, as rustls
    does for aws-lc-rs. A server of X25519 costs no retry; one of P-256 alone asks for its share (RFC 8446
    §4.1.4). P-384 is gone: a rustls server ranks it above X25519, so offering it made a server of rustls' former
    ring groups ask for it. D60's order put P-384 first. A server of P-384 alone (a CNSA-style configuration)
    now fails with the `dedens` client.
  - A rustls server takes, of the groups both sides have, the lowest `NamedGroup::rank` (post-quantum 0, P-384 1,
    X25519 and P-256 2), ties in the client's order (rustls 0.23.49 `server/hs.rs` `choose_suite_and_kx_group`,
    `msgs/enums.rs`); its provider's order is never read. So each `dedensd` listener, DoT, DoQ and DoH/3, has two
    configurations built by one function (the certificate, sessions stored and ticket keys shared, so a session
    resumes in either), one of X25519 and P-256, one with the hybrid too, and per ClientHello (`tls::choice`)
    takes the first for a client listing X25519, the second otherwise: the hybrid only from a client that cannot
    do without it. Over TCP rustls' `Acceptor` reads the ClientHello first; over QUIC a session of the classical
    configuration holds the CRYPTO frames back until the same acceptor has the whole ClientHello (at most
    `MAX_HELLO`, 64 KiB, past which it is the classical session's to refuse), then starts the chosen session
    (quinn has no hook). rustls shows the groups, not the shares: a client listing X25519 without its share is
    asked for it, one round trip more (a parser of our own would avoid it).
  - The wrapper holds a QUIC connection's ClientHello twice (the CRYPTO bytes and rustls' buffer), so a QUIC
    handshake is bounded in time as DoT's is (D47): `TCP_IDLE` in all, the slot dropped on expiry. The QUIC idle
    timer alone, reset by each packet, let a client that passed Retry trickle its ClientHello.
  - Rejected: one configuration with the hybrid (the hybrid from every client listing it, whose cost falls on
    `dedensd`); a parser of our own for QUIC's ClientHello (rustls reads it); `rustls-post-quantum` and aws-lc-rs
    (D60); ML-KEM of our own.
  - Live on 2026-12-13 (`just tls-live`): Cloudflare and Google over DoT, DoH and DoH/3 and AdGuard over DoT and
    DoQ took the hybrid, Quad9 over DoT X25519, none asking for a retry, our ClientHello spanning two QUIC
    Initials. OpenSSL 4.1 both ways (`just tls-interop`); its shares and ClientHellos are `testdata/tls/`
    (`just tls-capture`), the seeds of the fuzz targets `tls_key_share` and `tls_client_hello`.
  - Cost (`docs/benchmarks.md`, bench machine): the server's half of an exchange 82 µs against X25519's 60, a
    handshake in memory 0.12 ms more (6 %); the choice nothing measurable over TCP, a second reading of the
    ClientHello over QUIC (24 to 61 µs). The client pays the ML-KEM key whatever the server takes. Bytes: 1.2 KB
    more in the ClientHello, which spans two TCP segments and two QUIC Initials (a middlebox expecting one may
    break it, which browsers have braved since 2024; `dedensd`'s list downloads and `dedens`' RDAP send it to any
    host), 1.1 KB more in a hybrid ServerHello.
