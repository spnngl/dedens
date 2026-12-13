# dedensd

The server binary (D42, D44): sockets, files, signals and threads around `dedens_server::Pipeline`. RFC behaviour
belongs in `crates/dedens-server` and its sans-IO tests.

- State that `src/reload.rs`, `src/flights.rs` and `Readiness` in `src/health.rs` share between threads takes its types
  from `src/sync/mod.rs`, so the loom tests beside them see it (`just loom`, D135).
- A new DNS listener applies `action: drop` (`Pipeline::drops`) before it takes a connection slot or does a handshake
  (D91). The `health` listener is not one: it takes no access list, and answers any peer that reaches it, bounded by
  its connection cap alone; NetworkPolicy restricts it (D222).
- What the server waits for before it is ready registers a gate of `Readiness` (`health.rs`, D222): created before the
  first `build` and cloned to the reload thread, so a rebuild finds its gate as it was; the subsystem holds the `Gate`
  for as long as it lives, opens it once, and names it by what it is (`kubernetes`), never by a zone, as `/readyz`
  tells the name to any client.
- A `dnscrypt://` listener (D99) denies before it decrypts: `Pipeline::denies`, for both actions, in `serve/dnscrypt.rs` (UDP
  and the TCP codec), before any key work. Its keys live in `src/dnscrypt/`, one `Service` for all threads; time comes
  from the thread's `Io`, never `SystemTime`, but at start. `dnscrypt-keygen` is in the command line whatever the
  features, or the man page differs by build.
- A test that writes a key file goes through `util::write_key` (0600): a key others can read is refused (D115).
- The benches include `tests/util/server.rs` alone by `#[path]` (D170): it names nothing else of `util`.
- A test waits for a UDP reply on `util::udp_to`'s connected socket: an unconnected one takes the QUIC packets other
  tests' servers still send to its port for the reply. A socket that must stay unconnected skips what does not decode.
- `tests/listeners.rs` expects the `io_uring` driver on Linux 6.0 or later (D174); set `DEDENS_TEST_ALLOW_POLL` where seccomp refuses it.
- `serve/udp.rs`, `tcp.rs`, `dnscrypt.rs`, `upstream.rs`, `recurse.rs`, `prewarm.rs` and `isolate.rs` take the
  clock, tasks, timers and sockets from the thread's `Io` (`thread.io`, `serve::pause`), `clippy.toml` denying the
  rest, so that `dedens-sim` runs them (D182); a change there gets its scenario in `crates/dedens-sim/tests/serving.rs`,
  `recurse.rs`'s in `crates/dedens-sim/tests/recurse.rs`.
- A transport turns a `Step::Upstream` of `Pipeline::query` into an `Ask` with `Ask::after`, or its query jumps the
  line of those waiting for the validation allowance (D186), and hands a `Step::Park` to `upstream::answer`, which
  waits; a `Step::Resolve` becomes `Ask::Resolve`, which `serve/recurse.rs` drives (D195): its queries in flight
  are the thread's own, never shared across threads. A `Step::Transfer` comes over TCP and TLS only (the pipeline
  refuses transfers elsewhere, D214): `serve/tcp.rs`'s `send` streams it, `thread.pipeline()` again for each
  message; the other transports drop it.
- Measure a change to `src/serve/` with `just bench-dnsperf <base> <mode>` (modes in the justfile) and record it in
  `docs/benchmarks.md`. It builds on glibc, with the system allocator: measure a change to the allocator or its
  settings with `just bench-compare`, which runs the `Containerfile`'s musl binary.
- `src/lib.rs` is the crate; `src/main.rs` holds the musl build's allocator (D154; its huge pages off by
  `.cargo/config.toml`'s `CFLAGS`), then calls `dedensd::main` (D181). A configuration setting naming a file
  to read goes in `names_files` (`src/config/`), or `fuzz/`'s `read_config` opens the paths its inputs name.
- A root file (D128) is read through `roots::open`: a regular file, itself no link (`O_NOFOLLOW`), of a capped length. The anchors kept
  in `state_dir` are what the validators trust without a signature: written only from a pair `TrustAnchors::verified`
  accepted, and a reload that cannot read them keeps those `Held` in the `Store`. The RFC 5011 state (`rollover.rs`,
  D200) is read through it too, written only by `Rollover` from answers it verified, and held in the `Store`
  across reloads: only the thread reloading touches it.
- A zone file (D208) is read through `zones::Held`, in the `Store`: its `$INCLUDE` only inside the zone file's
  directory, canonical path checked; a zone failing to load once serving keeps its last version, never fails the reload.
- A secondary zone (D215) is the `dedensd-secondaries` thread's alone, its files in `state_dir/zones/` and its
  timers included, but for the start configuration's zones, which `main` reads before the listeners
  (`Restored::read`) and hands to the thread, never read twice: other threads send it commands (`Secondaries`), and it sends each version to the thread reloading
  (`Wake::Zone`), which holds it in `zones::Held` and builds the pipeline again. A version is kept on disk before it
  is sent; a write that fails is logged, and the version served all the same. `secondary::run` takes the clock,
  timers and sockets from its `Io`: `secondary/simulated.rs` runs it in `dedens-sim` (D219), whose
  `crates/dedens-sim/tests/secondary.rs` gets a scenario for a change of its timers or transfers.
- An updated primary (D216) keeps its files in the same layout (`secondary::zone_dir`, `disk::write_zone`), written by
  the thread reloading, not the secondaries': a `timers` file marks a secondary's directory, which updates neither
  read nor write (a zone that changed kind keeps its old copy). Whoever reads a zone's directory checks that.
- A NOTIFY taken (D217): a transport sends a `Step::Notify`'s reply and hands its `Notified` to
  `thread.current.notifies()`, which never waits; the secondaries' thread reads them beside its commands. The NOTIFY
  sent are the `dedensd-notify` thread's (`notify.rs`), fed by the thread reloading's `Notifier` from each
  configuration built: a new way for a zone's version to change goes through a rebuild, or its NOTIFY is not sent.
- tokio is the `dedensd-kubernetes-watch` thread's alone (`src/kubernetes/`, D226), a current-thread runtime under kube-rs;
  the rest of the server stays on compio, and nothing else spawns on it. The watches back off by their own
  `DefaultBackoff`, reset by a change (not by a list done: a 410 loop would relist every 800 ms): kube-rs's
  `default_backoff()` resets on any event and its watcher hands an `Init` over before each try of a list, so a
  refused list would be retried every 800 ms (`rotated_tokens_are_read_and_refusals_back_off`). A list is buffered on
  that thread and sent whole (`Watched::List`), never from its `Init`; every wait of the thread must end when the
  channel has no reader (`pause`, and `READER_CHECK` for a watch waiting on a quiet API), or a thread outlives its
  reader. `kubernetes::check` runs after `drop_root`, never before: kube-rs runs an exec plugin there.
- The Kubernetes source's thread, `dedensd-kubernetes` (`src/kubernetes/source.rs`, D227), owns the watches' receiver:
  dropping the `Arc` its `Weak` points to (`Running`, at a settings change or the end) ends it within `CHECK`, and the
  watches a second later. A version reaches the queries only through the source's `Slot` (one, replaced, so memory is
  the version served and one pending), the payload-free `Wake::Cluster` and a rebuild (`Read::Last`), as a
  secondary's does; `Held::generating` gives a new source its own `Slot`, so a replaced source's versions go
  nowhere. `pods`, `history` and `startup_timeout_ms` are applied in place at a reload (`pods` at reading time); any
  other setting restarts the source. It drains the channel before each build, so a list never waits behind one.
