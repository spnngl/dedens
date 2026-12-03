//! DNS transports (UDP, TCP, TLS, QUIC, HTTP/3, CoAP) on the compio runtime, over sans-IO cores.
//!
//! The only crate of the workspace that touches sockets and timers; `dedens-proto` stays free of I/O. Every module
//! but `dial`, which only the transports use, and `cookies`, the clients' table of cookies, is public, as several
//! items share a name (`Exchange`, `Options`, `Response`; D160). The modules are of two kinds:
//!
//! - Sans-IO, fed bytes and time, with no socket, clock or randomness: `exchange` (one query, D26), `doh` (the
//!   messages of DNS over HTTPS, D82), `coap` (CoAP and the messages of DNS over CoAP, D80), `resolv_conf`,
//!   `stamp` (feature `dnscrypt`, D102: the `sdns://` stamps of `DNSCrypt` resolvers and relays), `transfer::stream`
//!   (the response stream of a zone transfer, D210).
//! - On compio: `udp`, `tcp`, `quic`, `http3`, `doc` (feature `doc`) the transports, `dial` the QUIC endpoints and
//!   connections, `client` the exchange run over the transports, `authoritative` the client of a recursive
//!   resolver, a socket per query (D190), `transfer` the client of a zone transfer (D210), `io` the seam of the UDP
//!   and TCP pools (D134), `tls` the TLS configurations, `odoh` (feature `odoh`, D79) Oblivious `DoH`: its requests,
//!   responses and target classifier are sans-IO, but `odoh::client` fetches the configurations over `http3` and
//!   keeps them by the clock, `dnscrypt` (feature `dnscrypt`, D98) the `DNSCrypt` client: a resolver's
//!   certificates, fetched and kept by the clock, and the sealing of each query, which `client` sends over `udp`
//!   and `tcp`, and `entropy` draws the system's randomness for both, and for each step of a recursive resolution
//!   (D195).

#![forbid(unsafe_code)]
#![warn(clippy::print_stdout, clippy::print_stderr)]

/// A `tracing` debug event with the `tracing` feature; without it, nothing, its arguments not even compiled (D30).
macro_rules! debug {
    ($($event:tt)*) => {
        #[cfg(feature = "tracing")]
        tracing::debug!($($event)*);
    };
}

/// A `tracing` trace event, as [`debug!`].
macro_rules! trace {
    ($($event:tt)*) => {
        #[cfg(feature = "tracing")]
        tracing::trace!($($event)*);
    };
}

pub mod authoritative;
pub mod client;
pub mod coap;
mod cookies;
mod dial;
#[cfg(feature = "dnscrypt")]
pub mod dnscrypt;
#[cfg(feature = "doc")]
pub mod doc;
pub mod doh;
pub mod entropy;
pub mod exchange;
pub mod http3;
pub mod io;
pub mod notify;
#[cfg(feature = "odoh")]
pub mod odoh;
pub mod quic;
pub mod resolv_conf;
#[cfg(feature = "dnscrypt")]
pub mod stamp;
pub mod tcp;
pub mod tls;
pub mod transfer;
pub mod udp;
