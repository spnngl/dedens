//! Arbitrary bytes as a request head to `dedensd`'s health listener must never panic its reading, nor wait past its
//! bound, and are answered HTTP/1.1.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| dedens_fuzz::read_probe(data));
