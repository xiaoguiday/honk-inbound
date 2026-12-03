//! Redundancy for QUIC handshake datagrams.
//!
//! Measured on a cellular last mile (QMI dial-up, ~130 ms RTT to the node): the
//! *trailing* datagram of a short send burst never reaches the peer. A QUIC
//! client's flights are exactly that shape — a ~1.5 KiB ClientHello split into
//! two 1200-byte Initials, and the same two datagrams again once the Retry token
//! is adopted — so each flight arrives with its tail missing, the server cannot
//! reassemble the ClientHello, and it sends no Retry at all. The client then only
//! advances on its next PTO: 3 s later, past every dial budget we care about.
//!
//! Replaying the captured flight against the node shows the boundary precisely
//! (each variant replayed four times, on a fresh connection ID so the server held
//! no state for it):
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
//! Production traces agree: the flights that drew a Retry carried a third
//! datagram, and the ones that drew silence carried exactly two. That is also
//! why `quinn_proto::connection=trace` seemed to "fix" the problem — the extra
//! log writes space the two Initials far enough apart to become two bursts.
//!
//! So every datagram written while the handshake is in flight is written twice.
//! A duplicate costs 1200 B, QUIC receivers discard duplicate packet numbers, and
//! the server only needs one complete ClientHello. Duplication stops as soon as
//! the peer answers in 1-RTT (short header), with a hard cap so a dead path
//! cannot double the whole retransmission schedule.

use std::sync::LazyLock;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

/// Ceiling on duplicated datagrams per socket, i.e. `2 * CAP` datagrams on the
/// wire. A handshake normally needs four (two per flight, two flights); the rest
/// is headroom for PTO retransmissions on a path that is dropping heavily.
pub(crate) const DUPLICATED_DATAGRAMS: u32 = 16;

/// `HONK_QUIC_HANDSHAKE_DUP=0|false` turns the duplication off for A/B runs on a
/// live box; unset keeps it on.
static ENABLED: LazyLock<bool> = LazyLock::new(|| {
    std::env::var("HONK_QUIC_HANDSHAKE_DUP")
        .map(|value| !(value == "0" || value.eq_ignore_ascii_case("false")))
        .unwrap_or(true)
});

fn duplication_enabled() -> bool {
    *ENABLED
}

fn should_duplicate(handshake_done: bool, written: u32) -> bool {
    !handshake_done && written < DUPLICATED_DATAGRAMS
}

/// Counts the datagrams a socket has written and tracks whether the handshake
/// has completed, so only handshake traffic is duplicated.
#[derive(Debug, Default)]
pub(crate) struct HandshakeDuplicator {
    written: AtomicU32,
    handshake_done: AtomicBool,
}

impl HandshakeDuplicator {
    pub(crate) const fn new() -> Self {
        Self {
            written: AtomicU32::new(0),
            handshake_done: AtomicBool::new(false),
        }
    }

    /// Record one datagram handed to the socket.
    ///
    /// Returns `true` when the caller should write the same datagram a second
    /// time.
    pub(crate) fn duplicate_this(&self) -> bool {
        let written = self.written.fetch_add(1, Ordering::Relaxed);
        duplication_enabled() && should_duplicate(self.handshake_done(), written)
    }

    /// Note the first byte of a datagram received from the peer. QUIC uses long
    /// headers during the handshake and short headers afterwards, so a short
    /// header means the handshake is over and duplication can stop.
    pub(crate) fn note_inbound(&self, first_byte: u8) {
        if first_byte & 0x80 == 0 {
            self.handshake_done.store(true, Ordering::Relaxed);
        }
    }

    fn handshake_done(&self) -> bool {
        self.handshake_done.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicates_until_the_handshake_finishes() {
        let duplicator = HandshakeDuplicator::new();
        assert!(duplicator.duplicate_this() || !duplication_enabled());
        duplicator.note_inbound(0xf0); // Retry: still handshaking
        assert!(duplicator.duplicate_this() || !duplication_enabled());
        duplicator.note_inbound(0x40); // short header: 1-RTT
        for _ in 0..4 {
            assert!(!duplicator.duplicate_this());
        }
    }

    #[test]
    fn duplicate_count_is_capped() {
        let duplicator = HandshakeDuplicator::new();
        let duplicated = (0..(DUPLICATED_DATAGRAMS + 4))
            .filter(|_| duplicator.duplicate_this())
            .count();
        assert!(duplicated <= DUPLICATED_DATAGRAMS as usize);
    }

    #[test]
    fn two_datagram_flights_become_four_on_the_wire() {
        let duplicator = HandshakeDuplicator::new();
        let mut on_the_wire = 0;
        // ClientHello flight, then the tokenized retransmission of it.
        for _ in 0..4 {
            on_the_wire += 1;
            if duplicator.duplicate_this() {
                on_the_wire += 1;
            }
        }
        assert!(on_the_wire == 8 || (on_the_wire == 4 && !duplication_enabled()));
    }
}
