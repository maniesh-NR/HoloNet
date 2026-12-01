//! holo-quic — HoloNet QUIC v1 client-relay profile (RFC 9000/9001/9221).
//!
//! Chartered scope (ROADMAP §S3, Green-R2 rescoping at progress review
//! 0002): CLIENT-RELAY PROFILE ONLY — no 0-RTT, no connection migration,
//! no qlog, no QUIC v2; congestion control reuses holo-net's CUBIC.
//! Interoperability is interop-observable framing only: packets a
//! reference QUIC endpoint can decode, pinned via committed fixtures —
//! no live-network interop claim.
//!
//! Layer order is fixed by the charter amendment (each layer lands with
//! its tests before the next starts; see docs/S3-TEST-PLAN.md):
//!
//! - `varint`     — the RFC 9000 §16 variable-length integer codec
//!                  (layer 1, landed in this commit with its tests).
//! - `header`     — the RFC 9000 §17 long/short header codecs + the
//!                  receive-side packet-number window (layer 4; layers 2-3
//!                  landed as holo-crypto `quic` packet-protection
//!                  primitives and Initial secrets).
//! - `crypto`     — CRYPTO frame parse + the §7.5 reassembly buffer
//!                  (layer 5, dup/out-of-order safe, gap-held data never
//!                  delivered).
//! - `cid`        — the §5.1.1/§19.15 server-CID alias map (layer 5).
//! - `frames`     — the RFC 9000 §19.3 ACK and §19.8 STREAM codecs the
//!                  loss path needs (layer 6; minimal fail-closed forms).
//! - `loss`       — per-packet-number-space loss recovery, RFC 9002 §6
//!                  + Appendix A pseudocode with INJECTED logical time
//!                  and retransmit-only-unacked ranges (layer 6; the
//!                  seeded lossy-link harness lives in `lossy_link`,
//!                  test-only).
//! - `conn`       — the production relay connection (layer 7): the
//!                  layer-6 endpoint machinery lifted out of the test
//!                  harness, transport-agnostic, caller-driven; the
//!                  harness drives the SAME code with logical time.
//!                  The holo-engine driver pumps it over real loopback
//!                  UDP (docs/S3-LAYER7-TEST-PLAN.md).

pub mod cid;
pub mod conn;
pub mod crypto;
pub mod frames;
pub mod header;
pub mod loss;
pub mod varint;
#[cfg(test)]
mod lossy_link;

/// Errors surfaced by the QUIC codec layers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// A fixed-size or length-prefixed field ran past the end of the buffer.
    Truncated,
    /// A field value is structurally invalid under RFC 9000 (e.g. a
    /// varint needing more than 8 bytes is unrepresentable).
    Malformed(&'static str),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Truncated => write!(f, "truncated QUIC input"),
            Error::Malformed(what) => write!(f, "malformed QUIC input: {what}"),
        }
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;
