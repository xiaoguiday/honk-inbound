//! Redundancy for the opening datagrams of a QUIC handshake.
//!
//! Measured on a cellular last mile (QMI dial-up, ~130 ms RTT to the node): the
//! *last* datagram of a short send burst never reaches the peer. A QUIC client's
//! first flight is exactly that shape — a ~1.5 KiB ClientHello split into two
//! 1200-byte Initial datagrams — so the whole flight is swallowed and the server
//! sends no Retry at all. The client only recovers on its second or third PTO,
//! i.e. ~3 s later, which is past every dial budget we care about.
//!
//! Replaying the captured flight against the node shows the boundary precisely
//! (every variant replayed four times, each on a fresh connection ID so the
//! server held no state for it):
//!
//! | opening burst        | server answer                  |
//! |----------------------|--------------------------------|
//! | `A`                  | none                           |
//! | `A, B` (production)  | none (0 of 8 replays)          |
//! | `A, A, A, A`         | none (tail loss drops an `A`)  |
//! | `A, B, A`            | Retry in ~130 ms               |
//! | `A, B, B`            | Retry in ~130 ms               |
//! | `A, A, B, B`         | Retry in ~130 ms               |
//!
//! i.e. the trailing datagram of the burst is lost, and the ClientHello only
//! stays complete once the flight carries one redundant datagram. That also
//! explains why `quinn_proto::connection=trace` "fixed" the problem: the extra
//! log writes space the two Initials far enough apart to become two bursts.
//!
//! Writing the leading datagrams twice is cheap (at most
//! `DUPLICATED_DATAGRAMS * 1200 B` per connection) and protocol-legal: QUIC
//! receivers discard duplicate packet numbers, and the server only needs one
//! complete ClientHello.

use std::sync::LazyLock;
use std::sync::atomic::{AtomicU32, Ordering};

/// How many of the first datagrams written on a socket are sent twice.
///
/// Two covers the largest opening flight a client emits (an Initial split over
/// two datagrams); everything after it belongs to ordinary loss recovery, where
/// duplicates would only waste capacity.
pub(crate) const DUPLICATED_DATAGRAMS: u32 = 2;

/// `HONK_QUIC_FIRST_FLIGHT_DUP=0|false` turns the duplication off for A/B runs
/// on a live box; unset keeps it on.
static ENABLED: LazyLock<bool> = LazyLock::new(|| {
    std::env::var("HONK_QUIC_FIRST_FLIGHT_DUP")
        .map(|value| !(value == "0" || value.eq_ignore_ascii_case("false")))
        .unwrap_or(true)
});

fn duplication_enabled() -> bool {
    *ENABLED
}

fn should_duplicate(written: u32) -> bool {
    written < DUPLICATED_DATAGRAMS
}

/// Counts the datagrams a socket has written and decides which are duplicated.
#[derive(Debug, Default)]
pub(crate) struct FirstFlightDuplicator {
    written: AtomicU32,
}

impl FirstFlightDuplicator {
    pub(crate) const fn new() -> Self {
        Self {
            written: AtomicU32::new(0),
        }
    }

    /// Record one datagram handed to the socket.
    ///
    /// Returns `true` when the caller should write the same datagram a second
    /// time.
    pub(crate) fn duplicate_this(&self) -> bool {
        let written = self.written.fetch_add(1, Ordering::Relaxed);
        duplication_enabled() && should_duplicate(written)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_leading_datagrams_are_duplicated() {
        assert!(should_duplicate(0));
        assert!(should_duplicate(1));
        assert!(!should_duplicate(2));
        assert!(!should_duplicate(3));
    }

    #[test]
    fn a_two_datagram_flight_becomes_four_on_the_wire() {
        let duplicator = FirstFlightDuplicator::new();
        let mut on_the_wire = 0;
        for _ in 0..2 {
            on_the_wire += 1;
            if duplicator.duplicate_this() {
                on_the_wire += 1;
            }
        }
        // The environment override only ever removes duplicates, so the count
        // is two when disabled and four when enabled.
        assert!(on_the_wire == 4 || (on_the_wire == 2 && !duplication_enabled()));
    }

    #[test]
    fn datagram_counter_advances_without_duplicating() {
        let duplicator = FirstFlightDuplicator::new();
        for _ in 0..5 {
            duplicator.duplicate_this();
        }
        assert_eq!(duplicator.written.load(Ordering::Relaxed), 5);
    }
}
