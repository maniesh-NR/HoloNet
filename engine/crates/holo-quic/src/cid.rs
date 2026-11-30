//! Connection ID alias map (RFC 9000 §5.1.1 + §19.15) — S3 layer 5.
//!
//! The client-relay profile consumes server-issued connection IDs: the
//! server's handshake SCID is sequence number 0 (RFC 9000 §5.1.1), and
//! every NEW_CONNECTION_ID frame adds an entry whose sequence number MUST
//! increase by 1. Any ACTIVE connection ID is valid for the connection at
//! any time, so the incoming-packet dispatch maps every active server CID
//! (as the packet's DCID) to this connection — the alias map.

use std::collections::BTreeMap;

use crate::{Error, Result};

/// Default active_connection_id_limit advertised assumption for the
/// client-relay profile (RFC 9000 §5.1.1: endpoints MUST NOT provide more
/// connection IDs than the peer's limit; 2 is the minimum legal value).
pub const DEFAULT_ACTIVE_CID_LIMIT: usize = 8;

/// One active server-issued connection ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CidEntry {
    pub sequence: u64,
    pub cid: Vec<u8>,
    pub stateless_reset_token: [u8; 16],
}

/// Why a NEW_CONNECTION_ID frame was rejected (the RFC 9000 connection
/// error type it maps to, in the message).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CidError {
    /// Frame encoding broken (length 0 or > 20, Retire Prior To > Sequence
    /// Number) — FRAME_ENCODING_ERROR (RFC 9000 §19.15).
    FrameEncoding,
    /// Same sequence number for different CIDs, or a repeated CID with a
    /// different token/sequence — PROTOCOL_VIOLATION (RFC 9000 §19.15).
    ProtocolViolation,
    /// Active CIDs would exceed the peer's advertised
    /// active_connection_id_limit — CONNECTION_ID_LIMIT_ERROR
    /// (RFC 9000 §5.1.1).
    ConnectionIdLimit,
}

/// The server-side connection ID alias map for one connection.
#[derive(Debug, Clone)]
pub struct ScidAliasMap {
    limit: usize,
    /// Monotone high-water mark of Retire Prior To (RFC 9000 §19.15:
    /// smaller values in later frames have no effect).
    retire_prior_to: u64,
    by_sequence: BTreeMap<u64, CidEntry>,
    /// Next sequence number expected from the server (§5.1.1: MUST
    /// increase by 1).
    next_sequence: u64,
}

impl ScidAliasMap {
    /// Build the map from the handshake: the server's Source Connection ID
    /// in the long header is sequence number 0 (RFC 9000 §5.1.1).
    pub fn new(initial_scid: Vec<u8>, active_connection_id_limit: usize) -> Self {
        let mut by_sequence = BTreeMap::new();
        if !initial_scid.is_empty() {
            by_sequence.insert(
                0,
                CidEntry {
                    sequence: 0,
                    cid: initial_scid,
                    stateless_reset_token: [0; 16],
                },
            );
        }
        Self {
            limit: active_connection_id_limit.max(2),
            retire_prior_to: 0,
            by_sequence,
            next_sequence: 1,
        }
    }

    /// All currently active connection IDs (issued and not retired,
    /// RFC 9000 §5.1.1).
    pub fn active(&self) -> Vec<&CidEntry> {
        self.by_sequence.values().collect()
    }

    /// The active entry for a packet's Destination Connection ID, if any —
    /// the alias lookup used by incoming-packet dispatch.
    pub fn alias_for_dcid(&self, dcid: &[u8]) -> Option<&CidEntry> {
        self.by_sequence.values().find(|e| e.cid.as_slice() == dcid)
    }

    /// Sequence number the server must use for its next NEW_CONNECTION_ID.
    pub fn next_sequence(&self) -> u64 {
        self.next_sequence
    }

    /// Largest accepted Retire Prior To value.
    pub fn retire_prior_to(&self) -> u64 {
        self.retire_prior_to
    }

    /// Process a NEW_CONNECTION_ID frame (RFC 9000 §19.15): validate,
    /// retire everything below `retire_prior_to`, add the new CID.
    /// Receiving the SAME frame multiple times is not an error
    /// (idempotent); conflicting reuse of a sequence number or CID value
    /// is PROTOCOL_VIOLATION; exceeding the active-CID limit is
    /// CONNECTION_ID_LIMIT_ERROR.
    pub fn new_connection_id(
        &mut self,
        sequence: u64,
        retire_prior_to: u64,
        cid: Vec<u8>,
        stateless_reset_token: [u8; 16],
    ) -> Result<Vec<CidEntry>> {
        if cid.is_empty() || cid.len() > 20 {
            return Err(Error::Malformed(
                "NEW_CONNECTION_ID length 0 or > 20 (FRAME_ENCODING_ERROR)",
            ));
        }
        if retire_prior_to > sequence {
            return Err(Error::Malformed(
                "Retire Prior To > Sequence Number (FRAME_ENCODING_ERROR)",
            ));
        }
        if let Some(existing) = self.by_sequence.get(&sequence) {
            if existing.cid != cid || existing.stateless_reset_token != stateless_reset_token {
                return Err(Error::Malformed(
                    "sequence number reused for a different CID (PROTOCOL_VIOLATION)",
                ));
            }
            // Exact duplicate frame: idempotent (RFC 9000 §19.15).
            return Ok(Vec::new());
        }
        for entry in self.by_sequence.values() {
            if entry.cid == cid
                && (entry.sequence != sequence
                    || entry.stateless_reset_token != stateless_reset_token)
            {
                return Err(Error::Malformed(
                    "CID value reused with different sequence/token (PROTOCOL_VIOLATION)",
                ));
            }
        }
        if sequence != self.next_sequence {
            return Err(Error::Malformed(
                "NEW_CONNECTION_ID sequence number did not increase by 1 (PROTOCOL_VIOLATION)",
            ));
        }

        if retire_prior_to > self.retire_prior_to {
            self.retire_prior_to = retire_prior_to;
        }
        let retired: Vec<CidEntry> = self
            .by_sequence
            .range(..self.retire_prior_to)
            .map(|(_, e)| e.clone())
            .collect();
        for entry in &retired {
            self.by_sequence.remove(&entry.sequence);
        }

        self.by_sequence.insert(
            sequence,
            CidEntry {
                sequence,
                cid,
                stateless_reset_token,
            },
        );
        self.next_sequence = sequence + 1;

        if self.by_sequence.len() > self.limit {
            return Err(Error::Malformed(
                "active connection IDs exceed active_connection_id_limit (CONNECTION_ID_LIMIT_ERROR)",
            ));
        }
        Ok(retired)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token(n: u8) -> [u8; 16] {
        [n; 16]
    }

    #[test]
    fn scid_alias_map_new_connection_id() {
        // The handshake SCID is sequence number 0 (RFC 9000 §5.1.1).
        let mut map = ScidAliasMap::new(vec![0xaa, 0xbb, 0xcc], 4);
        assert_eq!(map.next_sequence(), 1);
        assert_eq!(map.active().len(), 1);
        assert_eq!(map.alias_for_dcid(&[0xaa, 0xbb, 0xcc]).unwrap().sequence, 0);
        assert!(map.alias_for_dcid(&[0x01]).is_none());

        // Server issues new CIDs: sequence numbers MUST increase by 1;
        // every active CID aliases to this connection for packet dispatch.
        assert!(map.new_connection_id(1, 0, vec![0x11; 4], token(1)).unwrap().is_empty());
        assert!(map.new_connection_id(2, 0, vec![0x22; 4], token(2)).unwrap().is_empty());
        assert_eq!(map.next_sequence(), 3);
        assert_eq!(map.alias_for_dcid(&[0x11; 4]).unwrap().sequence, 1);
        assert_eq!(map.alias_for_dcid(&[0x22; 4]).unwrap().sequence, 2);

        // The exact same frame received again (retransmission) is
        // idempotent, not an error (RFC 9000 §19.15).
        assert!(map.new_connection_id(2, 0, vec![0x22; 4], token(2)).unwrap().is_empty());
        assert_eq!(map.active().len(), 3);

        // Same sequence number with a different CID: PROTOCOL_VIOLATION.
        let err = map.new_connection_id(2, 0, vec![0x99; 4], token(2)).unwrap_err();
        assert!(err.to_string().contains("PROTOCOL_VIOLATION"));

        // Same CID value with a different token: PROTOCOL_VIOLATION.
        let err = map.new_connection_id(3, 0, vec![0x22; 4], token(3)).unwrap_err();
        assert!(err.to_string().contains("PROTOCOL_VIOLATION"));

        // Out-of-sequence addition: rejected (MUST increase by 1).
        let err = map.new_connection_id(4, 0, vec![0x44; 4], token(4)).unwrap_err();
        assert!(err.to_string().contains("PROTOCOL_VIOLATION"));

        // Retire Prior To > Sequence Number: FRAME_ENCODING_ERROR.
        let err = map.new_connection_id(3, 4, vec![0x33; 4], token(3)).unwrap_err();
        assert!(err.to_string().contains("FRAME_ENCODING_ERROR"));

        // A larger Retire Prior To retires the older CIDs; the new one is
        // added. Smaller values later have no effect (§19.15 high-water).
        let retired = map.new_connection_id(3, 2, vec![0x33; 4], token(3)).unwrap();
        assert_eq!(retired.len(), 2);
        assert_eq!(retired[0].sequence, 0);
        assert_eq!(retired[1].sequence, 1);
        assert_eq!(map.retire_prior_to(), 2);
        assert_eq!(map.active().len(), 2);
        assert!(map.alias_for_dcid(&[0xaa, 0xbb, 0xcc]).is_none());
        assert!(map.alias_for_dcid(&[0x33; 4]).is_some());
        assert!(map.new_connection_id(4, 1, vec![0x44; 4], token(4)).unwrap().is_empty());
        assert_eq!(map.retire_prior_to(), 2, "smaller Retire Prior To has no effect");

        // CID length 0 or > 20: FRAME_ENCODING_ERROR (§19.15).
        let err = map.new_connection_id(5, 0, Vec::new(), token(5)).unwrap_err();
        assert!(err.to_string().contains("FRAME_ENCODING_ERROR"));
        let err = map.new_connection_id(5, 0, vec![0x55; 21], token(5)).unwrap_err();
        assert!(err.to_string().contains("FRAME_ENCODING_ERROR"));

        // Exceeding the peer's active_connection_id_limit:
        // CONNECTION_ID_LIMIT_ERROR (RFC 9000 §5.1.1).
        let mut map = ScidAliasMap::new(vec![0xaa], 2);
        map.new_connection_id(1, 0, vec![0x11], token(1)).unwrap();
        let err = map.new_connection_id(2, 0, vec![0x22], token(2)).unwrap_err();
        assert!(err.to_string().contains("CONNECTION_ID_LIMIT_ERROR"));
    }
}
