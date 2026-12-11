//! The captured cluster, then arbitrary bytes as watch events: each version spliced from the last must be the one a
//! full build gives (D231).

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| dedens_fuzz::kubernetes_splice(data));
