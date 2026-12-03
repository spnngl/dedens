//! The integration tests of `dedens-net`, one binary (D162): a module per topic, with the RFC and section in its
//! docs and in the names of its tests.

mod authoritative;
mod client;
mod coap;
#[cfg(feature = "dnscrypt")]
mod dnscrypt;
mod doh;
mod exchange;
mod notify;
#[cfg(feature = "odoh")]
mod odoh;
mod quic;
#[cfg(feature = "dnscrypt")]
mod stamps;
mod tcp;
mod tls;
mod transfer;
mod udp;
mod util;
