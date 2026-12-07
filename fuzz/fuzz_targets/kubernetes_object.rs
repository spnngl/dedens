//! Arbitrary bytes read by k8s-openapi as a Kubernetes object or list, then mapped, must never panic.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| dedens_fuzz::kubernetes_object(data));
