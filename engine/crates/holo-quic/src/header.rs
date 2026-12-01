//! QUIC header codecs (RFC 9000 §17) — S3 layer 4.
//!
//! Long-header codec for the Initial and Handshake packet types (0-RTT and
//! Retry parse but are rejected as out of profile), short-header codec for
//! 1-RTT, and the receive-side packet-number window (RFC 9000 §17.1 /
//! A.3) seeded from the FIRST received packet in a number space.
//!
//! Protection boundary: the DCID/SCID, version, token and Length fields are
//! readable from the protected packet; only the first byte's low bits and
//! the Packet Number field are header-protection protected (RFC 9001 §5.4).
//! Callers therefore parse first, remove header protection (holo-crypto
//! `quic::remove_header_protection`), then decode the packet number through
//! [`PnWindow`].

use crate::varint;
use crate::{Error, Result};
use holo_crypto::quic as quic_crypto;

/// QUIC version 1 (RFC 9000 §15).
pub const VERSION_1: u32 = 0x0000_0001;

/// Version field value of a Version Negotiation packet (RFC 9000 §17.2.1).
pub const VERSION_NEGOTIATION: u32 = 0x0000_0000;

/// Connection IDs are 0..160 bits (RFC 9000 §17.2): at most 20 bytes in
/// version 1, and a receiver MUST drop a version 1 long header with a
/// larger length.
pub const MAX_CID_LEN: usize = 20;

/// Long-header packet types (RFC 9000 §17.2 table).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LongPacketType {
    Initial,
    ZeroRtt,
    Handshake,
    Retry,
}

/// A parsed long header (RFC 9000 §17.2). `pn_offset` is the offset of the
/// (header-protection protected) Packet Number field within the packet;
/// the packet number itself is decoded after header protection removal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LongHeader {
    pub packet_type: LongPacketType,
    pub version: u32,
    pub dcid: Vec<u8>,
    pub scid: Vec<u8>,
    /// Initial packets only (RFC 9000 §17.2.2); empty for the other types.
    pub token: Vec<u8>,
    /// Length of Packet Number + Protected Payload (Initial/0-RTT/Handshake).
    pub length: u64,
    pub pn_offset: usize,
}

impl LongHeader {
    /// Structural parse of the long header from the wire. Fail-closed on:
    /// fixed bit not set (§17.2: MUST be discarded), Version Negotiation
    /// (version 0) and any non-version-1 version, CID lengths over 20 bytes
    /// (§17.2 version-1 rule), and truncation. 0-RTT and Retry headers
    /// PARSE here (their invariant fields are well-defined) but are
    /// rejected by [`LongHeader::parse_profile`].
    pub fn parse(buf: &[u8]) -> Result<Self> {
        let first = *buf.first().ok_or(Error::Truncated)?;
        if first & 0x80 == 0 {
            return Err(Error::Malformed("long header: form bit not set"));
        }
        if first & 0x40 == 0 {
            return Err(Error::Malformed("fixed bit not set (MUST discard, RFC 9000 sec 17.2)"));
        }
        if buf.len() < 5 {
            return Err(Error::Truncated);
        }
        let version = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
        if version == VERSION_NEGOTIATION {
            return Err(Error::Malformed("version negotiation out of profile"));
        }
        if version != VERSION_1 {
            return Err(Error::Malformed("unsupported QUIC version (fail-closed)"));
        }
        let packet_type = match (first & 0x30) >> 4 {
            0x0 => LongPacketType::Initial,
            0x1 => LongPacketType::ZeroRtt,
            0x2 => LongPacketType::Handshake,
            _ => LongPacketType::Retry,
        };
        let mut pos = 5usize;
        let dcil = *buf.get(pos).ok_or(Error::Truncated)?;
        if dcil as usize > MAX_CID_LEN {
            return Err(Error::Malformed("DCID length over 20 bytes (MUST drop, RFC 9000 sec 17.2)"));
        }
        pos += 1;
        let dcid = buf
            .get(pos..pos + dcil as usize)
            .ok_or(Error::Truncated)?
            .to_vec();
        pos += dcil as usize;
        let scil = *buf.get(pos).ok_or(Error::Truncated)?;
        if scil as usize > MAX_CID_LEN {
            return Err(Error::Malformed("SCID length over 20 bytes (MUST drop, RFC 9000 sec 17.2)"));
        }
        pos += 1;
        let scid = buf
            .get(pos..pos + scil as usize)
            .ok_or(Error::Truncated)?
            .to_vec();
        pos += scil as usize;

        let (token, length, pn_offset) = match packet_type {
            LongPacketType::Retry => {
                // Retry carries Retry Token + 16-byte integrity tag instead
                // of Length/PN (RFC 9000 §17.2.5); parsing the token is
                // Retry-handling work, out of this profile.
                (Vec::new(), 0, pos)
            }
            LongPacketType::Initial => {
                let (token_len, used) = varint::decode_at(buf, pos)?;
                pos += used;
                let token = buf
                    .get(pos..pos + token_len as usize)
                    .ok_or(Error::Truncated)?
                    .to_vec();
                pos += token_len as usize;
                let (length, used) = varint::decode_at(buf, pos)?;
                pos += used;
                (token, length, pos)
            }
            LongPacketType::ZeroRtt | LongPacketType::Handshake => {
                let (length, used) = varint::decode_at(buf, pos)?;
                pos += used;
                (Vec::new(), length, pos)
            }
        };
        Ok(Self {
            packet_type,
            version,
            dcid,
            scid,
            token,
            length,
            pn_offset,
        })
    }

    /// Profile-level parse (docs/S3-TEST-PLAN.md: "0-RTT parse-only
    /// reject"): structurally valid 0-RTT and Retry headers are an error in
    /// the client-relay profile, fail-closed.
    pub fn parse_profile(buf: &[u8]) -> Result<Self> {
        let hdr = Self::parse(buf)?;
        match hdr.packet_type {
            LongPacketType::ZeroRtt => {
                Err(Error::Malformed("0-RTT out of profile (parse-only reject)"))
            }
            LongPacketType::Retry => Err(Error::Malformed("Retry out of profile")),
            _ => Ok(hdr),
        }
    }

    /// Packet Number field length from the UNPROTECTED first byte
    /// (RFC 9000 §17.1: the two low bits plus one). Only valid after header
    /// protection has been removed.
    pub fn pn_len(&self, unprotected_first_byte: u8) -> usize {
        quic_crypto::pn_len(unprotected_first_byte)
    }

    /// Read the (post-header-protection-removal) truncated packet number
    /// bytes at [`LongHeader::pn_offset`], big-endian.
    pub fn truncated_pn(&self, packet: &[u8], pn_len: usize) -> Result<u64> {
        let end = self.pn_offset + pn_len;
        let field = packet.get(self.pn_offset..end).ok_or(Error::Truncated)?;
        let mut v = 0u64;
        for b in field {
            v = (v << 8) | *b as u64;
        }
        Ok(v)
    }
}

/// A parsed short header (RFC 9000 §17.3, 1-RTT). The Destination
/// Connection ID length is NOT on the wire — the recipient supplies the
/// length it expects for its own CID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShortHeader {
    pub spin: bool,
    pub key_phase: bool,
    pub dcid: Vec<u8>,
    pub pn_offset: usize,
}

impl ShortHeader {
    /// Structural parse of the short header. Fail-closed on: form bit set,
    /// fixed bit not set (§17.3: MUST be discarded), `dcid_len` over 20
    /// bytes, and truncation. The spin/key phase/pn-length bits of byte 0
    /// read here are the PROTECTED values except for the form/fixed/spin
    /// bits (spin is not protected; reserved/key-phase/pn-length are).
    pub fn parse(buf: &[u8], dcid_len: usize) -> Result<Self> {
        let first = *buf.first().ok_or(Error::Truncated)?;
        if first & 0x80 == 0x80 {
            return Err(Error::Malformed("short header: form bit set"));
        }
        if first & 0x40 == 0 {
            return Err(Error::Malformed("fixed bit not set (MUST discard, RFC 9000 sec 17.3)"));
        }
        if dcid_len > MAX_CID_LEN {
            return Err(Error::Malformed("DCID length over 20 bytes (RFC 9000 sec 17.3)"));
        }
        if buf.len() < 1 + dcid_len {
            return Err(Error::Truncated);
        }
        let dcid = buf[1..1 + dcid_len].to_vec();
        Ok(Self {
            spin: first & 0x20 != 0,
            key_phase: first & 0x04 != 0,
            dcid,
            pn_offset: 1 + dcid_len,
        })
    }

    /// Packet Number field length from the UNPROTECTED first byte
    /// (RFC 9000 §17.3: the two low bits plus one). Only valid after header
    /// protection has been removed — the key-phase and pn-length bits of
    /// byte 0 are header-protection protected (§17.3).
    pub fn pn_len(&self, unprotected_first_byte: u8) -> usize {
        quic_crypto::pn_len(unprotected_first_byte)
    }

    /// Read the (post-header-protection-removal) truncated packet number
    /// bytes at [`ShortHeader::pn_offset`], big-endian.
    pub fn truncated_pn(&self, packet: &[u8], pn_len: usize) -> Result<u64> {
        let end = self.pn_offset + pn_len;
        let field = packet.get(self.pn_offset..end).ok_or(Error::Truncated)?;
        let mut v = 0u64;
        for b in field {
            v = (v << 8) | *b as u64;
        }
        Ok(v)
    }
}

/// Receive-side packet-number window (RFC 9000 §17.1): the expected packet
/// is the highest received packet number plus one, decoded with the A.3
/// algorithm. The window is seeded by the FIRST received packet in the
/// number space, decoded against expected = 1 (no acknowledged
/// predecessor), whose recovered value becomes the first `largest_pn` —
/// the convention pinned by the layer-2 fixture
/// `pn_cipher_roundtrip_and_window_seed_first_packet`.
pub struct PnWindow {
    largest_pn: Option<u64>,
}

impl PnWindow {
    pub fn new() -> Self {
        Self { largest_pn: None }
    }

    /// The highest received packet number so far, if any packet was decoded.
    pub fn largest_pn(&self) -> Option<u64> {
        self.largest_pn
    }

    /// Decode a packet's truncated packet number against the window
    /// (RFC 9000 §17.1 + A.3) and update `largest_pn` when it advanced.
    /// `pn_nbits` is the Packet Number field length in bits (8 * pn_len).
    pub fn decode(&mut self, truncated: u64, pn_nbits: u32) -> u64 {
        let pn = match self.largest_pn {
            None => quic_crypto::decode_packet_number(0, truncated, pn_nbits),
            Some(largest) => quic_crypto::decode_packet_number(largest, truncated, pn_nbits),
        };
        if self.largest_pn.map_or(true, |largest| pn > largest) {
            self.largest_pn = Some(pn);
        }
        pn
    }
}

impl Default for PnWindow {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Fixtures (docs/S3-TEST-PLAN.md fixture policy: committed hex,
    // byte-exact, provenance cited):
    // - A.2 client Initial unprotected header (RFC 9001 A.1/A.2, verbatim
    //   from the RFC 9001 sample, re-pinned against rfc9001.md at
    //   quicwg/base-drafts).
    // - A.3 server Initial unprotected header (RFC 9001 A.3, verbatim).
    // - Handshake header DERIVED from the A.3 server Initial: the type
    //   bits set to Handshake (0x02) and the Initial-only Token Length
    //   field removed, per the RFC 9000 §17.2/§17.2.4 field layouts (no
    //   Handshake fixture is published in RFC 9001 A; values
    //   computation-verified at write time).
    // - A.5 short-header 1-RTT packet (RFC 9001 A.5, verbatim, protected)
    //   with its published mask aefefe7d03.
    const A2_CLIENT_INITIAL: &str = "c300000001088394c8f03e5157080000449e00000002";
    const A3_SERVER_INITIAL: &str = "c1000000010008f067a5502a4262b50040750001";
    const HANDSHAKE_DERIVED: &str = "e1000000010008f067a5502a4262b540750001";
    const A5_PROTECTED_PACKET: &str = "4cfe4189655e5cd55c41f69080575d7999c25a5bfb";
    const A5_MASK: &str = "aefefe7d03";
    const CHACHA_HP: &str = "25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4";

    fn hex(s: &str) -> Vec<u8> {
        holo_crypto::from_hex(s)
    }

    #[test]
    fn long_header_initial_fixture_decode_pinned_fields() {
        let buf = hex(A2_CLIENT_INITIAL);
        let hdr = LongHeader::parse(&buf).expect("A.2 client Initial parses");
        assert_eq!(hdr.packet_type, LongPacketType::Initial);
        assert_eq!(hdr.version, 1);
        assert_eq!(hdr.dcid, hex("8394c8f03e515708"));
        assert!(hdr.scid.is_empty());
        assert!(hdr.token.is_empty());
        assert_eq!(hdr.length, 1182, "Length varint 0x449e decodes to 1182");
        assert_eq!(hdr.pn_offset, 18);
        // Unprotected fixture: pn length from the first byte's low bits
        // (0xc3 -> 4), packet number plain big-endian.
        assert_eq!(hdr.pn_len(buf[0]), 4);
        assert_eq!(hdr.truncated_pn(&buf, 4).unwrap(), 2);

        // The server Initial fixture (A.3) pins the empty-DCID shape: DCID
        // is empty, SCID carries f067a5502a4262b5, 2-byte pn = 1.
        let buf = hex(A3_SERVER_INITIAL);
        let hdr = LongHeader::parse(&buf).expect("A.3 server Initial parses");
        assert_eq!(hdr.packet_type, LongPacketType::Initial);
        assert_eq!(hdr.version, 1);
        assert!(hdr.dcid.is_empty());
        assert_eq!(hdr.scid, hex("f067a5502a4262b5"));
        assert!(hdr.token.is_empty());
        assert_eq!(hdr.length, 0x75);
        assert_eq!(hdr.pn_offset, 18);
        assert_eq!(hdr.pn_len(buf[0]), 2);
        assert_eq!(hdr.truncated_pn(&buf, 2).unwrap(), 1);

        // Trailing garbage after a complete header must not confuse the
        // pinned field reads (the length varint stops at 2 bytes here).
        let mut padded = buf.clone();
        padded.extend_from_slice(&[0xde, 0xad]);
        let hdr2 = LongHeader::parse(&padded).expect("parse ignores type-specific payload");
        assert_eq!(hdr2.pn_offset, hdr.pn_offset);
        assert_eq!(hdr2.length, hdr.length);
    }

    #[test]
    fn long_header_handshake_fixture_decode_pinned_fields() {
        let buf = hex(HANDSHAKE_DERIVED);
        let hdr = LongHeader::parse_profile(&buf).expect("Handshake header parses in profile");
        assert_eq!(hdr.packet_type, LongPacketType::Handshake);
        assert_eq!(hdr.version, 1);
        assert!(hdr.dcid.is_empty());
        assert_eq!(hdr.scid, hex("f067a5502a4262b5"));
        assert!(hdr.token.is_empty(), "Handshake has no Token field");
        assert_eq!(hdr.length, 0x75);
        // Without the Initial Token Length field the pn sits one byte
        // earlier than in the A.3 Initial shape.
        assert_eq!(hdr.pn_offset, 17);
        assert_eq!(hdr.pn_len(buf[0]), 2);
        assert_eq!(hdr.truncated_pn(&buf, 2).unwrap(), 1);
    }

    #[test]
    fn short_header_fixture_decode_pinned_fields() {
        let mut pkt = hex(A5_PROTECTED_PACKET);
        let hdr = ShortHeader::parse(&pkt, 0).expect("A.5 short header parses");
        assert_eq!(hdr.pn_offset, 1);
        // Protected values: key phase bit reads 0 before unprotection too,
        // but the pn-length bits are masked — do not trust them yet.
        assert!(!hdr.spin);

        // The mask recomputed from the A.5 hp key + sample IS the RFC's
        // published aefefe7d03 (§5.1→§5.4 chain, layer-2 cross-tie).
        let sample = quic_crypto::sample(&pkt, hdr.pn_offset).expect("sample present");
        let mask = quic_crypto::hp_mask_chacha20(&hex(CHACHA_HP).try_into().unwrap(), &sample);
        assert_eq!(mask, hex(A5_MASK).as_slice());

        let pn_len = quic_crypto::remove_header_protection(&mut pkt, hdr.pn_offset, &mask)
            .expect("packet complete enough for hp removal");
        assert_eq!(pn_len, 3);
        assert_eq!(pkt[0], 0x42, "unprotected first byte pinned byte-exact");
        assert_eq!(pkt[0] & 0x04, 0, "true key phase bit reads clear only after hp removal");
        let truncated = hdr.truncated_pn(&pkt, pn_len).unwrap();
        assert_eq!(truncated, 0x00bff4, "truncated pn = 49140 (A.5)");

        // The full packet number 654360564 is only recoverable against a
        // window seeded near it (here: a first packet at pn-1); the A.3
        // window decode lands exactly on the RFC's value.
        let mut window = PnWindow::new();
        assert_eq!(window.decode(654_360_563, 32), 654_360_563);
        assert_eq!(window.decode(truncated, 24), 654_360_564);
        assert_eq!(window.largest_pn(), Some(654_360_564));
    }

    #[test]
    fn version_mismatch_rejected_fail_closed() {
        // Version Negotiation (version 0) is out of profile.
        let mut vn = hex("c000000000");
        vn.extend_from_slice(&[0x08]);
        vn.extend_from_slice(&hex("8394c8f03e515708"));
        assert!(matches!(
            LongHeader::parse(&vn),
            Err(Error::Malformed("version negotiation out of profile"))
        ));
        assert!(LongHeader::parse_profile(&vn).is_err());

        // Non-version-1 versions are rejected fail-closed (QUIC v2 and a
        // plausible draft/grease value alike).
        for v in ["6b3343cf", "00000002", "ffffffff"] {
            let mut buf = vec![0xc3u8];
            buf.extend_from_slice(&hex(v));
            buf.extend_from_slice(&hex("00")); // DCIL
            assert!(matches!(
                LongHeader::parse(&buf),
                Err(Error::Malformed("unsupported QUIC version (fail-closed)"))
            ));
        }

        // Fixed bit cleared: MUST discard (§17.2/§17.3).
        let mut fb = hex(A2_CLIENT_INITIAL);
        fb[0] &= !0x40;
        assert!(matches!(
            LongHeader::parse(&fb),
            Err(Error::Malformed("fixed bit not set (MUST discard, RFC 9000 sec 17.2)"))
        ));
        let sfb = vec![0x00u8];
        assert!(matches!(
            ShortHeader::parse(&sfb, 0),
            Err(Error::Malformed("fixed bit not set (MUST discard, RFC 9000 sec 17.3)"))
        ));

        // CID length over 20 bytes: MUST drop (§17.2 version-1 rule).
        let mut long_cid = hex("c300000001");
        long_cid.push(21);
        long_cid.extend(std::iter::repeat(0xab).take(21));
        assert!(matches!(
            LongHeader::parse(&long_cid),
            Err(Error::Malformed("DCID length over 20 bytes (MUST drop, RFC 9000 sec 17.2)"))
        ));

        // 0-RTT parses (parse-only reject semantics) but is out of profile.
        let zrtt = hex("d100000001088394c8f03e515708000040750001");
        assert_eq!(
            LongHeader::parse(&zrtt).expect("0-RTT header is structurally parseable").packet_type,
            LongPacketType::ZeroRtt
        );
        assert!(matches!(
            LongHeader::parse_profile(&zrtt),
            Err(Error::Malformed("0-RTT out of profile (parse-only reject)"))
        ));

        // Retry parses its invariant part but is out of profile.
        let retry = hex("f000000001088394c8f03e51570802112233");
        assert_eq!(
            LongHeader::parse(&retry).expect("Retry header is structurally parseable").packet_type,
            LongPacketType::Retry
        );
        assert!(matches!(
            LongHeader::parse_profile(&retry),
            Err(Error::Malformed("Retry out of profile"))
        ));

        // Truncation cutting any header field is an error, never a panic.
        // (A prefix containing every header field is a complete header;
        // Length-vs-remaining cross-checking is packet reassembly work,
        // layer 5.) The A.2 header ends at pn_offset = 18.
        let buf = hex(A2_CLIENT_INITIAL);
        for n in 0..18 {
            assert!(LongHeader::parse(&buf[..n]).is_err(), "prefix len {n} must be rejected");
        }
        assert!(LongHeader::parse(&buf).is_ok());
        assert!(ShortHeader::parse(&[], 0).is_err());
    }

    #[test]
    fn pn_decode_window_seeded_from_first_packet() {
        // The FIRST packet in a space seeds the window: decoded against
        // expected = 1, its recovered value becomes largest_pn (the
        // layer-2 pinned convention: pn=2 from a 4-byte field).
        let mut window = PnWindow::new();
        assert_eq!(window.largest_pn(), None);
        assert_eq!(window.decode(2, 32), 2);
        assert_eq!(window.largest_pn(), Some(2));

        // Upward in-window advance: largest 0x100, next packet 0x180 sent
        // with a 1-byte pn (0x80) decodes to the full value and advances.
        let mut window = PnWindow::new();
        assert_eq!(window.decode(0x100, 32), 0x100);
        assert_eq!(window.decode(0x80, 8), 0x180);
        assert_eq!(window.largest_pn(), Some(0x180));

        // Downward retransmit inside the window (below largest) decodes
        // correctly and does NOT move the window backwards. (A retransmit
        // further than half a window below expected cannot be sent with a
        // 1-byte pn at all — the sender widens the field.)
        assert_eq!(window.decode(0x20, 8), 0x120);
        assert_eq!(window.largest_pn(), Some(0x180));

        // Wrapped pn sequence: packets decoded across the 2^62 - 1 limit
        // land on the RFC's exact values (layer-2 wrap case, via window).
        let mut window = PnWindow::new();
        assert_eq!(window.decode(quic_crypto::MAX_PACKET_NUMBER - 1, 62), quic_crypto::MAX_PACKET_NUMBER - 1);
        assert_eq!(window.decode(0xff, 8), quic_crypto::MAX_PACKET_NUMBER);
        assert_eq!(window.largest_pn(), Some(quic_crypto::MAX_PACKET_NUMBER));
    }
}
