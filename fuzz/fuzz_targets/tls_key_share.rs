//! Arbitrary key shares of X25519MLKEM768, a client's to the server side and a server's to the client side, as they
//! are and over real shares, must never panic; a share left whole gives both sides the same secret.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| dedens_fuzz::tls_key_share(data));
