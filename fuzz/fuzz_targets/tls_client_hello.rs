//! Arbitrary bytes as the Initial CRYPTO stream of a QUIC connection, read for the `ClientHello`'s key exchange
//! groups whole and cut, must never panic and give one answer.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| dedens_fuzz::tls_client_hello(data));
