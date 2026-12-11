# dedens-kubernetes

The Kubernetes API's objects mapped from k8s-openapi's types (D223), and the cluster domain built from them (D225),
sans-IO; the kube-rs client over them is `dedensd`'s `kubernetes` module (D226), the serving step 08's.

- k8s-openapi builds only for exactly one Kubernetes minor. No crate enables a `v1_*` feature, `dedensd` included
  (D226): the minor is `K8S_OPENAPI_ENABLED_VERSION` in `.cargo/config.toml` (`1.35`), which every build of the
  workspace and of `fuzz/` reads, `cargo doc` and `just rapx` included (a dev-dependency's feature would leave those
  without one), and the environment overrides (a crate's feature would fix the minor: "Both v1_… and v1_… features
  are enabled" for any other). `[env]` is found from the working directory: a build from outside the repository gets
  no minor (as the linker settings, D150, D151). A k8s-openapi update checks that its `build.rs` `MIN..=MAX` still
  holds this minor.
- Map only fields every minor of `testdata/kubernetes/` has (`MINORS` of `dedens-testkit`), and in a shape the types
  of each minor agree on: where they differ (`EndpointSlice::endpoints` is `Vec` to 1.35, `Option<Vec>` from 1.36)
  read through `Items`. `just check` runs `kubernetes-minors`: library and fuzz crate built and the library tested
  for each captured minor (`kubernetes_minors` of the `justfile`, to change with `MINORS`).
- A `Refusal` is the version of an object this crate would not hold: the caller drops that key's version it held
  (an update and a deletion alike), it does not keep the old one. Narrow what a check refuses (D223): a field of one
  element drops that element (`EndpointSlice::dropped`), counted by the caller; only what makes the object
  meaningless refuses it whole. A new check says which, with the field in D223's list of what departs from the API's.
- k8s-openapi reads the JSON, a required field absent or `null` as its type's default (`addressType` `""`, a Service
  port `0`): a check reads that default as the field absent.
- The fuzz target is `fuzz/src/kubernetes.rs` (the `fuzz` crate, not this one): a new object mapped here goes there,
  with its captures as seeds in `justfile` and `fuzz/src/smoke.rs`.
- `Mirror` (D225) is what steps 07 and 08 drive: 07 turns kube-rs `watcher::Event`s into `Event` and `List`, 08
  debounces (`Settings::debounce`, `Debounce::pause` between builds) and calls `Mirror::build_next` (D231) only after
  `apply` or `replace` returned true, restarting the watch of each resource `relists` names, at most once a resource
  a minute, with backoff (churn at a bound would else relist up to 100 000 objects per removal), and starting its serial from
  max(clock, last served + 1) when it keeps a version across restarts, else waiting 1 s (`next_serial` knows only the
  clock; that covers a restart within the second alone: a clock stepped back with no kept serial is unguarded, unless
  08 reads its secondaries' SOA). The mirror holds a slice as `Ready` alone: a slice's field a record reads, newly
  mapped, goes in `Ready::of` (`mirror.rs`), or it is neither kept nor compared; a Service is held whole.
- `Mirror::build_next` (D231, `next.rs`) builds again only the Services `dirty` names and the PTR owners of the
  addresses they held or hold. A new input a record reads marks its Service dirty where `apply` takes it (`touch`,
  `touch_namespace`), or the spliced version differs from `Mirror::build`'s: debug builds assert they are equal, and
  `tests/next.rs`'s proptest compares them.
- A version's records are D221's and D225's alone; one CoreDNS answers differently is listed in `tests/build.rs`
  `NOT_COMPARED` with its reason, else the comparison with step 01's captures fails.
