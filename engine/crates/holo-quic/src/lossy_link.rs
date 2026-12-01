//! The seeded lossy-link harness over the PRODUCTION relay connection
//! (`conn::RelayConn`) — S3 layer 6 acceptance + the layer-7 lift
//! (docs/S3-TEST-PLAN.md §Layer 6, docs/S3-LAYER7-TEST-PLAN.md).
//!
//! The connection logic lives in `conn` (production code); this harness
//! supplies only the deterministic environment: the lossy link derives
//! its drop/reorder decisions ONLY from the seed (one global LCG stream,
//! consumed chronologically as datagrams are injected — c2s batch first,
//! then s2c, each round), the logical clock advances exactly 1 ms per
//! round, and no wall clock or OS randomness is read anywhere.
//!
//! In-flight bounding: holo-net's CUBIC is `Instant`-based and cannot be
//! driven by the injected logical clock without breaking the pinned
//! determinism rule, so the harness leaves the connection's Application
//! Data window unset (the IW10 packet cap, CUBIC's starting cwnd); the
//! real wall-clock loop sets the CUBIC byte window via
//! `RelayConn::set_appdata_window` (layer 7).

use crate::conn::{RelayConfig, RelayConn, RelayScript};
use crate::loss::PnSpace;

use holo_crypto::sha256;

/// The pinned LCG (docs/S3-TEST-PLAN.md §Layer 6): Knuth MMIX constants,
/// decision value = top 32 bits of the advanced state.
pub struct Lcg {
    state: u64,
}

impl Lcg {
    pub fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    /// Advance the state once and return the decision value (top 32
    /// bits).
    pub fn draw(&mut self) -> u64 {
        self.state = self
            .state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.state >> 32
    }
}

/// One datagram's lossy-link decisions (drawn per datagram in send
/// order; two draws: drop first, then reorder).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decision {
    pub drop: bool,
    pub swap_with_next: bool,
}

/// Derive the decision list for `datagram_count` datagrams from the seed
/// ONLY — no feedback from contents, sizes, or timing.
pub fn derive_decisions(seed: u64, datagram_count: usize) -> Vec<Decision> {
    let mut lcg = Lcg::new(seed);
    (0..datagram_count)
        .map(|_| {
            let drop = lcg.draw() % 100 < 10;
            let swap_with_next = lcg.draw() % 100 < 5;
            Decision {
                drop,
                swap_with_next,
            }
        })
        .collect()
}

/// Reorder-window size (pinned: pairwise reorder per 200-datagram
/// window; swaps never cross a window boundary).
const WINDOW: u64 = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Direction {
    ClientToServer,
    ServerToClient,
}

/// The lossy link: consumes decisions from ONE chronological LCG stream
/// and applies them per direction. A swap decision on datagram i
/// exchanges positions i and i+1 of the delivery sequence as scanned in
/// send order; a dropped datagram is removed wherever it ended up.
struct Link {
    lcg: Lcg,
    counters: [u64; 2],
    dropped: usize,
    reordered: usize,
}

impl Link {
    fn new(seed: u64) -> Self {
        Self {
            lcg: Lcg::new(seed),
            counters: [0, 0],
            dropped: 0,
            reordered: 0,
        }
    }

    fn deliver(&mut self, direction: Direction, batch: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
        let dir_idx = match direction {
            Direction::ClientToServer => 0,
            Direction::ServerToClient => 1,
        };
        let n = batch.len();
        let base = self.counters[dir_idx];
        self.counters[dir_idx] += n as u64;
        let mut decisions = Vec::with_capacity(n);
        for _ in 0..n {
            let drop = self.lcg.draw() % 100 < 10;
            let swap_with_next = self.lcg.draw() % 100 < 5;
            decisions.push(Decision {
                drop,
                swap_with_next,
            });
        }
        let mut seq: Vec<usize> = (0..n).collect();
        for i in 0..n {
            if decisions[i].swap_with_next
                && i + 1 < n
                && (base + i as u64) % WINDOW != WINDOW - 1
            {
                seq.swap(i, i + 1);
                self.reordered += 1;
            }
        }
        let delivered: Vec<usize> = seq
            .iter()
            .copied()
            .filter(|&orig| !decisions[orig].drop)
            .collect();
        self.dropped += n - delivered.len();
        delivered
            .into_iter()
            .map(|orig| batch[orig].clone())
            .collect()
    }
}

// ---------------------------------------------------------------------------
// Pinned environment constants (docs/S3-TEST-PLAN.md §Layer 6)
// ---------------------------------------------------------------------------

const WORKLOAD_BYTES: usize = 100 * 1024;
const WORKLOAD_PATTERN: u8 = 0xA5;

const CLIENT_DCID: [u8; 8] = 0x8394c8f03e515708u64.to_be_bytes(); // RFC 9001 A.1
const SERVER_SCID: [u8; 8] = 0xf067a5502a4262b5u64.to_be_bytes(); // RFC 9001 A.3
const CLIENT_SCID: [u8; 8] = 0xc001d0c5a17d4b16u64.to_be_bytes();

/// Deterministic bound on simulated rounds before the exchange is
/// declared non-convergent (an honest test failure).
const MAX_ROUNDS: u64 = 100_000;

/// End-to-end outcome of one simulated exchange.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimResult {
    pub rounds: u64,
    pub dropped: usize,
    pub reordered: usize,
    pub client_app_retransmissions: u64,
    pub client_initial_retransmissions: u64,
    pub client_handshake_retransmissions: u64,
    pub server_initial_retransmissions: u64,
    pub server_handshake_retransmissions: u64,
    pub delivered_stream_sha256: [u8; 32],
}

/// Run the full client exchange (handshake + the 100 KB workload) over
/// the seeded lossy link, on the PRODUCTION connection code.
/// Deterministic for a fixed seed.
pub fn run_lossy_exchange(seed: u64, workload: &[u8]) -> SimResult {
    assert_eq!(workload.len(), WORKLOAD_BYTES);
    let profile_secret = [0x42u8; 32]; // deterministic harness secret
    let client = RelayConn::client(RelayConfig {
        is_client: true,
        dcid: CLIENT_DCID.to_vec(),
        client_scid: CLIENT_SCID.to_vec(),
        server_scid: SERVER_SCID.to_vec(),
        profile_secret,
        script: RelayScript::default(),
        stream_out: workload.to_vec(),
    });
    let server = RelayConn::server(RelayConfig::server(
        profile_secret,
        SERVER_SCID.to_vec(),
        RelayScript::default(),
    ));
    let mut client = client;
    let mut server = server;
    let mut link = Link::new(seed);
    let mut server_delivered: Vec<u8> = Vec::with_capacity(WORKLOAD_BYTES);
    let mut rounds = 0u64;
    for round in 1..=MAX_ROUNDS {
        rounds = round;
        let now = round;
        let c2s = client.poll_transmit(now);
        let to_server = link.deliver(Direction::ClientToServer, c2s);
        for d in &to_server {
            server.on_datagram(d, now);
        }
        let s2c = server.poll_transmit(now);
        let to_client = link.deliver(Direction::ServerToClient, s2c);
        for d in &to_client {
            client.on_datagram(d, now);
        }
        server_delivered.extend_from_slice(&server.stream_take());
        let converged = client.is_established()
            && server.is_established()
            && server_delivered.len() == WORKLOAD_BYTES
            && client.unacked_in_flight(PnSpace::ApplicationData) == 0
            && client.unacked_in_flight(PnSpace::Handshake) == 0;
        if converged {
            break;
        }
    }
    assert!(
        client.is_established() && server.is_established(),
        "lossy-link exchange did not complete the handshake in {rounds} rounds"
    );
    assert_eq!(
        server_delivered.len(),
        WORKLOAD_BYTES,
        "lossy-link exchange did not deliver the workload in {rounds} rounds"
    );
    let counts = client.retransmission_counts();
    let server_counts = server.retransmission_counts();
    SimResult {
        rounds,
        dropped: link.dropped,
        reordered: link.reordered,
        client_app_retransmissions: counts[2],
        client_initial_retransmissions: counts[0],
        client_handshake_retransmissions: counts[1],
        server_initial_retransmissions: server_counts[0],
        server_handshake_retransmissions: server_counts[1],
        delivered_stream_sha256: sha256::digest(&server_delivered),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Pinned values (docs/S3-TEST-PLAN.md §Layer 6): the LCG stream was
    // independently recomputed in Python (mod-2^64 arithmetic) when the
    // layer-6 plan was drafted — seed 42, first 20 decision values:
    // 0x91778aed 0x39b7f8a5 0x69afc5a5 0xa161c43f 0xae1e2aac 0x06b6f019
    // 0x05921db2 0x27074b2d 0x79557f7c 0x06593f7b 0x5b541b11 0x8765f02d
    // 0xeba3f0c4 0x5396a2e4 0xcbbefa59 0x6410386b 0xc9d01b05 0x1133a8b6
    // 0x6bf6b203 0xb51dac10. Among the first 86 datagrams' DROP
    // decisions the pinned firings are datagrams
    // {6, 15, 41, 44, 49, 62, 64, 82} (1-indexed) and the REORDER
    // firings are datagrams {77, 81}.

    #[test]
    fn lossy_link_lcg_stream_matches_pinned_values() {
        let mut lcg = Lcg::new(42);
        let pinned: [u64; 20] = [
            0x91778aed, 0x39b7f8a5, 0x69afc5a5, 0xa161c43f, 0xae1e2aac, 0x06b6f019,
            0x05921db2, 0x27074b2d, 0x79557f7c, 0x06593f7b, 0x5b541b11, 0x8765f02d,
            0xeba3f0c4, 0x5396a2e4, 0xcbbefa59, 0x6410386b, 0xc9d01b05, 0x1133a8b6,
            0x6bf6b203, 0xb51dac10,
        ];
        for (i, expected) in pinned.iter().enumerate() {
            assert_eq!(
                lcg.draw(),
                *expected,
                "LCG decision {i} diverged from the pinned stream"
            );
        }
        // The full decision list for 86 datagrams (two draws each) keeps
        // the pinned drop/reorder firings.
        let decisions = derive_decisions(42, 86);
        let drops: Vec<usize> = decisions
            .iter()
            .enumerate()
            .filter(|(_, d)| d.drop)
            .map(|(i, _)| i + 1)
            .collect();
        assert_eq!(drops, vec![6, 15, 41, 44, 49, 62, 64, 82]);
        let reorders: Vec<usize> = decisions
            .iter()
            .enumerate()
            .filter(|(_, d)| d.swap_with_next)
            .map(|(i, _)| i + 1)
            .collect();
        assert_eq!(reorders, vec![77, 81]);
    }

    #[test]
    fn lossy_link_determinism_same_seed_same_decision_list() {
        let a = derive_decisions(42, 500);
        let b = derive_decisions(42, 500);
        assert_eq!(a, b, "same seed must give the same decision list");
        let c = derive_decisions(43, 500);
        assert_ne!(a, c, "a different seed must give a different list");
    }

    #[test]
    fn lossy_link_seed42_100kb_handshake_and_stream() {
        let workload = vec![WORKLOAD_PATTERN; WORKLOAD_BYTES];
        let expected_sha = sha256::digest(&workload);
        let first = run_lossy_exchange(42, &workload);
        assert_eq!(
            first.delivered_stream_sha256, expected_sha,
            "the workload must arrive byte-exact (asserted by content hash)"
        );
        assert!(first.client_handshake_retransmissions <= 3); // 3 x ideal(1)
        assert!(first.server_handshake_retransmissions <= 9); // 3 x ideal(3)
        assert!(first.client_initial_retransmissions <= 6); // 3 x ideal(2)
        assert!(first.server_initial_retransmissions <= 3); // 3 x ideal(1)
        assert!(
            first.client_app_retransmissions <= 258,
            "pinned ceiling: 3 x ideal(86) = 258 retransmissions"
        );
        assert!(first.dropped > 0 && first.reordered > 0);
        // Same seed -> the SAME run (rounds, losses, retransmissions).
        let second = run_lossy_exchange(42, &workload);
        assert_eq!(first, second, "the exchange must be deterministic per seed");
    }
}
