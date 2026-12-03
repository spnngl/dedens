//! Arbitrary bytes as a NOTIFY and the datagrams that come back must never panic, and a datagram taken as its
//! response is of its ID and question, signed when it was (D217).

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| dedens_fuzz::notify_answer(data));
