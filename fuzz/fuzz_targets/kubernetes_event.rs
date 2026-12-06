//! Arbitrary bytes as a Kubernetes watch stream must never panic, and its lines must make the stream again.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| dedens_fuzz::kubernetes_event(data));
