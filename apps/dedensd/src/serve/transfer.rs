//! Zone transfers out over TCP and TLS (D214): their bounds, for all threads, and their metric. The stream itself
//! is the connection's ([`super::tcp`]).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::time::Duration;

use crate::sync::{Mutex, PoisonError};

/// Transfers at once, for all threads: BIND's `transfers-out` default (its reference manual). Past them a request is
/// answered SERVFAIL (RFC 9103 §6.3.3). Knot and NSD bound them only by their TCP connections (Knot's
/// `tcp-max-clients`, `src/knot/conf/schema.c`; NSD's `tcp-count`, `options.c`).
pub(crate) const TRANSFERS: usize = 10;

/// Transfers at once to one client: the most BIND asks of one primary as a secondary (`transfers-per-ns`, its
/// reference manual), so that one client leaves room for the others. A client is an IPv4 address, or an IPv6 /64:
/// a host owns the whole of its /64 (RFC 4291 §2.5.4, RFC 7421), and would take as many clients as it has addresses.
pub(crate) const TRANSFERS_PER_CLIENT: usize = 2;

/// How long a transfer may take: BIND's `max-transfer-time-out` default (its reference manual), 120 minutes. Past
/// it the connection closes. A client that reads nothing loses it sooner, at [`super::tcp::TCP_WRITE`].
pub(crate) const TRANSFER_TIME: Duration = Duration::from_mins(120);

/// Transfers counted by `type`, `axfr` or `ixfr` (as sent: an IXFR answered with the zone is `axfr`), and
/// `outcome`: `done`, `limited` (over [`TRANSFERS`] or [`TRANSFERS_PER_CLIENT`], answered SERVFAIL), `refused` (the
/// zone's transfer list denies the client, or the transport carries no stream: REFUSED, counted by the authoritative
/// stage, or by [`super::tcp`] for a codec that cannot stream), or `cut` (closed before its
/// end: a revoked key or grant, [`TRANSFER_TIME`], the client gone).
pub(crate) use dedens_server::TRANSFERS_TOTAL;

/// Describes the metric of transfers.
pub(crate) fn describe() {
    metrics::describe_counter!(
        TRANSFERS_TOTAL,
        "Zone transfers out, by type: axfr or ixfr, and outcome: done, limited (too many at once), refused (not permitted or not supported), or cut (D214)."
    );
}

/// The transfers running, for all threads and across reloads.
#[derive(Debug, Default)]
pub(crate) struct Transfers(Mutex<Running>);

/// The transfers running, and to whom.
#[derive(Debug, Default)]
struct Running {
    total: usize,
    clients: HashMap<IpAddr, usize>,
}

impl Transfers {
    /// A place for a transfer to `client`, given back when dropped; `None` past [`TRANSFERS`] or
    /// [`TRANSFERS_PER_CLIENT`] of its [`bucket`].
    pub(crate) fn take(&self, client: IpAddr) -> Option<Turn<'_>> {
        let client = bucket(client);
        let mut running = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if running.total >= TRANSFERS {
            return None;
        }
        let count = running.clients.entry(client).or_default();
        if *count >= TRANSFERS_PER_CLIENT {
            return None;
        }
        *count += 1;
        running.total += 1;
        Some(Turn {
            transfers: self,
            client,
        })
    }
}

/// The client `address` counts as: itself when IPv4 (an IPv4-mapped IPv6 address as the IPv4 one it maps), the
/// first 64 bits of its address when IPv6.
fn bucket(address: IpAddr) -> IpAddr {
    let canonical = address.to_canonical();
    match canonical {
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & (u128::MAX << 64))),
        IpAddr::V4(_) => canonical,
    }
}

/// A transfer's place, given back when dropped.
#[derive(Debug)]
pub(crate) struct Turn<'t> {
    transfers: &'t Transfers,
    client: IpAddr,
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        let mut running = (self.transfers.0)
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        running.total -= 1;
        if let Some(count) = running.clients.get_mut(&self.client) {
            *count -= 1;
            if *count == 0 {
                running.clients.remove(&self.client);
            }
        }
    }
}

// Loom's locks run inside a model only (D135).
#[cfg(test)]
#[cfg(not(dedens_loom))]
mod tests {
    use std::net::IpAddr;

    use super::{TRANSFERS, TRANSFERS_PER_CLIENT, Transfers};

    fn client(n: u8) -> IpAddr {
        IpAddr::from([192, 0, 2, n])
    }

    #[test]
    fn s6_3_3_transfers_are_bounded_per_client_and_in_all() {
        let transfers = Transfers::default();
        let first: Vec<_> = (0..TRANSFERS_PER_CLIENT)
            .map(|_| transfers.take(client(0)).expect("a place"))
            .collect();
        assert!(transfers.take(client(0)).is_none());
        let others: Vec<_> = (1..).map_while(|n| transfers.take(client(n))).collect();
        assert_eq!(first.len() + others.len(), TRANSFERS);
        drop(first);
        assert!(transfers.take(client(0)).is_some());
        drop(others);
        let running = transfers.0.lock().expect("unpoisoned");
        assert_eq!((running.total, running.clients.len()), (0, 0));
    }

    #[test]
    fn a_client_is_an_ipv4_address_or_an_ipv6_64() {
        let address = |text: &str| -> IpAddr { text.parse().expect("an address") };
        let transfers = Transfers::default();
        // 192.0.2.1 and its mapped form are one client; 2001:db8::1 and 2001:db8::ffff:1 are in one /64.
        let held: Vec<_> = [
            "192.0.2.1",
            "::ffff:192.0.2.1",
            "2001:db8::1",
            "2001:db8::ffff:1",
        ]
        .map(|text| transfers.take(address(text)).expect("a place"))
        .into();
        assert!(transfers.take(address("192.0.2.1")).is_none());
        assert!(transfers.take(address("::ffff:192.0.2.1")).is_none());
        assert!(transfers.take(address("2001:db8::2:0:0:1")).is_none());
        // Others are other clients: another IPv4 address, another /64.
        assert!(transfers.take(address("192.0.2.2")).is_some());
        assert!(transfers.take(address("2001:db8:0:1::1")).is_some());
        drop(held);
        let running = transfers.0.lock().expect("unpoisoned");
        assert_eq!((running.total, running.clients.len()), (0, 0));
    }

    #[test]
    fn the_metric_of_transfers_is_described() {
        use metrics_util::debugging::DebuggingRecorder;

        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        metrics::with_local_recorder(&recorder, || {
            super::describe();
            metrics::counter!(super::TRANSFERS_TOTAL, "type" => "axfr", "outcome" => "done")
                .increment(1);
        });
        let snapshot = snapshotter.snapshot().into_vec();
        let described: Vec<_> = snapshot
            .iter()
            .map(|(key, _, help, _)| (key.key().name(), help.is_some()))
            .collect();
        assert_eq!(described, [(super::TRANSFERS_TOTAL, true)]);
    }
}
