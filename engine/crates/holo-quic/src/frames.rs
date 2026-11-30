//! QUIC frame codecs needed by loss recovery (RFC 9000 §19) — S3 layer 6.
//!
//! [`StreamFrame`] (§19.8) and [`AckFrame`] (§19.3). The client-relay
//! profile emits and parses a strictly minimal subset, fail-closed:
//!
//! - STREAM: only the OFF|LEN forms, type `0x0E` (no FIN) and `0x0F`
//!   (FIN). The other six forms parse to errors here — the profile's
//!   sender is uniform, and a receiver that cannot parse a form must not
//!   guess (A3-F13 spirit).
//! - ACK: only the ack-only type `0x02` (no ECN counts; ECN is unused in
//!   the profile).
//!
//! All multi-byte integers are RFC 9000 §16 varints via [`crate::varint`].

use crate::varint;
use crate::{Error, Result};

/// STREAM frame in the OFF|LEN|FIN form (type `0x0F`, RFC 9000 §19.8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamFrame {
    pub stream_id: u64,
    pub offset: u64,
    /// FIN bit (§19.8): the sender will not send more data on this stream.
    pub fin: bool,
    pub data: Vec<u8>,
}

impl StreamFrame {
    /// Encode as type `0x0E` (no FIN) or `0x0F` (FIN) onto `out`.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        if self.stream_id > varint::MAX || self.offset > varint::MAX {
            return Err(Error::Malformed("stream frame field overflows a varint"));
        }
        out.push(if self.fin { 0x0F } else { 0x0E });
        varint::encode(self.stream_id, out)?;
        varint::encode(self.offset, out)?;
        varint::encode(self.data.len() as u64, out)?;
        out.extend_from_slice(&self.data);
        Ok(())
    }

    /// Parse a STREAM frame from `buf`. Only the `0x0E`/`0x0F` (OFF|LEN)
    /// forms are accepted; any other frame type (including the other
    /// STREAM forms) is a profile error, and truncation never yields
    /// partial data.
    pub fn parse(buf: &[u8]) -> Result<(Self, usize)> {
        let first = *buf.first().ok_or(Error::Truncated)?;
        let fin = match first {
            0x0E => false,
            0x0F => true,
            0x08..=0x0D => {
                return Err(Error::Malformed(
                    "stream frame form out of profile (profile emits OFF|LEN)",
                ))
            }
            _ => return Err(Error::Malformed("not a stream frame type")),
        };
        let mut pos = 1;
        let (stream_id, n) = varint::decode_at(buf, pos)?;
        pos += n;
        let (offset, n) = varint::decode_at(buf, pos)?;
        pos += n;
        let (len, n) = varint::decode_at(buf, pos)?;
        pos += n;
        let len = usize::try_from(len).map_err(|_| Error::Malformed("stream length over usize"))?;
        let data = buf
            .get(pos..pos.checked_add(len).ok_or(Error::Truncated)?)
            .ok_or(Error::Truncated)?
            .to_vec();
        pos += len;
        Ok((
            Self {
                stream_id,
                offset,
                fin,
                data,
            },
            pos,
        ))
    }
}

/// ACK frame, ack-only form (type `0x02`, RFC 9000 §19.3).
///
/// `ranges` holds the acknowledged CONTIGUOUS packet-number ranges in
/// DESCENDING order (highest first), inclusive; `ranges[0]` is anchored at
/// `largest_ack`. `ack_delay` is in microseconds on the wire (§19.3) and
/// decoded to microseconds here; the loss engine converts to its
/// millisecond domain at the RTT-update boundary (RFC 9002 §5.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AckFrame {
    pub largest_ack: u64,
    /// ACK Delay field in microseconds (§19.3).
    pub ack_delay_us: u64,
    /// Acknowledged contiguous ranges, descending, inclusive, anchored at
    /// `largest_ack`.
    pub ranges: Vec<(u64, u64)>,
}

impl AckFrame {
    /// Encode as type `0x02`. `ranges` must be descending, contiguous
    /// per-range, with `ranges[0].1 == largest_ack`; anything else is a
    /// caller bug and errors here rather than hitting the wire.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        let first = self.ranges.first().ok_or(Error::Malformed(
            "ACK frame with no ranges (ACK requires at least one range)",
        ))?;
        if first.1 != self.largest_ack {
            return Err(Error::Malformed(
                "ACK frame first range must be anchored at largest acknowledged",
            ));
        }
        out.push(0x02);
        varint::encode(self.largest_ack, out)?;
        varint::encode(self.ack_delay_us, out)?;
        varint::encode(self.ranges.len() as u64, out)?;
        varint::encode(self.largest_ack - first.0, out)?;
        let mut prev_smallest = first.0;
        for range in &self.ranges[1..] {
            if range.1 >= prev_smallest.saturating_sub(1) {
                return Err(Error::Malformed(
                    "ACK frame ranges must be descending and non-overlapping",
                ));
            }
            varint::encode(prev_smallest - range.1 - 2, out)?; // Gap (§19.3)
            varint::encode(range.1 - range.0, out)?; // ACK Range length
            prev_smallest = range.0;
        }
        Ok(())
    }

    /// Parse a type-`0x02` ACK frame from `buf`.
    pub fn parse(buf: &[u8]) -> Result<(Self, usize)> {
        let first = *buf.first().ok_or(Error::Truncated)?;
        if first != 0x02 {
            return Err(Error::Malformed(
                "not an ack-only ACK frame (ECN form out of profile)",
            ));
        }
        let mut pos = 1;
        let (largest_ack, n) = varint::decode_at(buf, pos)?;
        pos += n;
        let (ack_delay_us, n) = varint::decode_at(buf, pos)?;
        pos += n;
        let (range_count, n) = varint::decode_at(buf, pos)?;
        pos += n;
        let (first_range, n) = varint::decode_at(buf, pos)?;
        pos += n;
        let mut ranges = Vec::new();
        let mut largest = largest_ack;
        let mut len = first_range;
        for i in 0..range_count {
            if i > 0 {
                let (gap, n) = varint::decode_at(buf, pos)?;
                pos += n;
                let (range_len, n) = varint::decode_at(buf, pos)?;
                pos += n;
                // Next range's largest sits below the previous range's
                // smallest minus the gap (§19.3: gap counts the packets
                // between the ranges, plus the one already below).
                largest = match largest.checked_sub(len).and_then(|s| s.checked_sub(gap + 2)) {
                    Some(v) => v,
                    None => {
                        return Err(Error::Malformed("ACK frame range underflows packet numbers"))
                    }
                };
                len = range_len;
            }
            let smallest = largest
                .checked_sub(len)
                .ok_or(Error::Malformed("ACK frame range underflows packet numbers"))?;
            ranges.push((smallest, largest));
        }
        if ranges.is_empty() {
            return Err(Error::Malformed("ACK frame with zero ranges"));
        }
        Ok((
            Self {
                largest_ack,
                ack_delay_us,
                ranges,
            },
            pos,
        ))
    }

    /// True if `pn` falls inside any acknowledged range.
    pub fn covers(&self, pn: u64) -> bool {
        self.ranges.iter().any(|r| r.0 <= pn && pn <= r.1)
    }
}
