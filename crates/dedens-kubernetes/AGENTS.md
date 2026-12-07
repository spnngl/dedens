# dedens-kubernetes

The Kubernetes API's objects mapped from k8s-openapi's types, sans-IO (D223); the kube-rs client over them is step
07's.

- k8s-openapi builds only for exactly one Kubernetes minor. This crate enables no `v1_*` feature: the minor is
  `K8S_OPENAPI_ENABLED_VERSION` in `.cargo/config.toml` (`1.35`), which every build of the workspace and of `fuzz/`
  reads, `cargo doc` and `just rapx` included (a dev-dependency's feature would leave those without one). A crate
  that enables a `v1_*` feature (step 07's `dedensd`) names the same minor, or the build stops ("Both v1_… and v1_…
  features are enabled"); a new minor is that variable and that feature changed together.
- Map only fields every minor of `testdata/kubernetes/` has (`MINORS` of `dedens-testkit`): the same code builds for
  each.
- A `Refusal` is the version of an object this crate would not hold: the caller drops that key's version it held
  (an update and a deletion alike), it does not keep the old one. Narrow what a check refuses (D223): a field of one
  element drops that element (`EndpointSlice::dropped`), counted by the caller; only what makes the object
  meaningless refuses it whole. A new check says which, with the field in D223's list of what departs from the API's.
- k8s-openapi reads the JSON, a required field absent or `null` as its type's default (`addressType` `""`, a Service
  port `0`): a check reads that default as the field absent.
- The fuzz target is `fuzz/src/kubernetes.rs` (the `fuzz` crate, not this one): a new object mapped here goes there,
  with its captures as seeds in `justfile` and `fuzz/src/smoke.rs`.
