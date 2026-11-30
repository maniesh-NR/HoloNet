//! CRYPTO frame parse + reassembly (RFC 9000 §7.5/§19.6) — S3 layer 5.
//!
//! Each encryption level carries a separate CRYPTO stream starting at
//! offset 0 (RFC 9000 §7.5); there is no FIN. The receiver must offer the
//! cryptographic protocol an IN-ORDER byte stream, so out-of-order and
//! duplicate CRYPTO frames are buffered by offset and only contiguous
//! data is delivered, exactly once.
//!
//! Frame layout (§19.6):
//!
//! ```text
//!    CRYPTO Frame {
//!      Type (i) = 0x06,
//!      Offset (i),
//!      Length (i),
//!      Crypto Data (..),
//!    }
//! ```

use crate::varint;
use crate::{Error, Result};

/// Largest offset delivered on a CRYPTO stream (RFC 9000 §7.5): offset +
/// data length cannot exceed 2^62-1; exceeding it is a connection error of
/// type FRAME_ENCODING_ERROR or CRYPTO_BUFFER_EXCEEDED.
pub const MAX_CRYPTO_OFFSET: u64 = (1 << 62) - 1;

/// Default cap on buffered (gap-held) CRYPTO data per encryption level
/// (exceeding it maps to CRYPTO_BUFFER_EXCEEDED, RFC 9000 §7.5). The
/// Initial/Handshake flight is a few KiB in practice; 64 KiB leaves ample
/// headroom for reordering without unbounded buffering.
pub const DEFAULT_BUFFER_CAP: usize = 64 * 1024;

/// A parsed CRYPTO frame body (RFC 9000 §19.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CryptoFrame {
    pub offset: u64,
    pub data: Vec<u8>,
}

/// Parse a CRYPTO frame (type 0x06) from the start of `buf`; returns the
/// frame and the number of bytes consumed. Fail-closed on truncation and
/// on the §7.5 offset limit.
pub fn parse_crypto_frame(buf: &[u8]) -> Result<(CryptoFrame, usize)> {
    let (typ, used) = varint::decode(buf).map_err(|_| Error::Truncated)?;
    if typ != 0x06 {
        return Err(Error::Malformed("expected CRYPTO frame type 0x06"));
    }
    let mut pos = used;
    let (offset, used) = varint::decode_at(buf, pos)?;
    pos += used;
    let (length, used) = varint::decode_at(buf, pos)?;
    pos += used;
    if offset > MAX_CRYPTO_OFFSET {
        return Err(Error::Malformed("CRYPTO offset limit exceeded (FRAME_ENCODING_ERROR)"));
    }
    let end = pos
        .checked_add(length as usize)
        .ok_or(Error::Malformed("CRYPTO offset limit exceeded (FRAME_ENCODING_ERROR)"))?;
    let data = buf.get(pos..end).ok_or(Error::Truncated)?.to_vec();
    let frame = CryptoFrame { offset, data };
    if frame
        .offset
        .checked_add(frame.data.len() as u64)
        .map_or(false, |end| end > MAX_CRYPTO_OFFSET)
    {
        return Err(Error::Malformed("CRYPTO offset limit exceeded (FRAME_ENCODING_ERROR)"));
    }
    Ok((frame, end))
}

/// What happened to a pushed CRYPTO frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pushed {
    /// The data extended the contiguous prefix; [`CryptoBuffer::take`] can
    /// deliver it immediately.
    Delivered,
    /// Buffered behind a gap; not delivered (RFC 9000 §7.5: the
    /// cryptographic protocol only ever sees an in-order stream).
    Buffered,
    /// A duplicate of already-buffered or already-delivered data;
    /// discarded.
    Duplicate,
}

/// Reassembly buffer for one encryption level's CRYPTO stream
/// (RFC 9000 §7.5). [`CryptoBuffer::take`] yields contiguous bytes from
/// offset 0, each byte exactly once; anything beyond a gap is held, never
/// delivered.
pub struct CryptoBuffer {
    cap: usize,
    /// Delivery point: everything before this offset has been taken.
    delivered: u64,
    /// Buffered chunks with offset >= delivered, sorted, non-overlapping.
    chunks: Vec<(u64, Vec<u8>)>,
}

impl CryptoBuffer {
    pub fn new() -> Self {
        Self::with_cap(DEFAULT_BUFFER_CAP)
    }

    pub fn with_cap(cap: usize) -> Self {
        Self {
            cap,
            delivered: 0,
            chunks: Vec::new(),
        }
    }

    /// The delivery point: everything before this offset has been taken.
    pub fn delivered(&self) -> u64 {
        self.delivered
    }

    /// Bytes held behind a gap.
    pub fn buffered_bytes(&self) -> usize {
        self.chunks.iter().map(|(_, d)| d.len()).sum()
    }

    /// There is buffered data that cannot be delivered yet (a gap ahead).
    pub fn gap_ahead(&self) -> bool {
        !self.chunks.is_empty()
    }

    /// Push received CRYPTO data at `offset`. Overlapping data must match
    /// byte-for-byte (a conflicting overlap is tampering — fail-closed).
    /// Data that would push the buffer past the cap is a connection error
    /// of type CRYPTO_BUFFER_EXCEEDED (RFC 9000 §7.5).
    pub fn push(&mut self, offset: u64, data: &[u8]) -> Result<Pushed> {
        if data.is_empty() {
            return Err(Error::Malformed("empty CRYPTO frame"));
        }
        if offset
            .checked_add(data.len() as u64)
            .map_or(true, |end| end > MAX_CRYPTO_OFFSET)
        {
            return Err(Error::Malformed("CRYPTO offset limit exceeded (FRAME_ENCODING_ERROR)"));
        }
        let end = offset + data.len() as u64;
        if end <= self.delivered {
            return Ok(Pushed::Duplicate);
        }

        let start = offset.max(self.delivered);
        let data = &data[(start - offset) as usize..];
        let stop = start + data.len() as u64;

        // Overlapping buffered data must match byte-for-byte.
        for (coff, cdata) in &self.chunks {
            let cend = *coff + cdata.len() as u64;
            let ov_start = start.max(*coff);
            let ov_end = stop.min(cend);
            if ov_start < ov_end {
                let a = &data[(ov_start - start) as usize..(ov_end - start) as usize];
                let b = &cdata[(ov_start - coff) as usize..(ov_end - coff) as usize];
                if a != b {
                    return Err(Error::Malformed("conflicting CRYPTO data (tamper)"));
                }
            }
        }

        // Clip the new data into non-overlapping pieces against the
        // already-buffered ranges.
        let mut pieces: Vec<(u64, Vec<u8>)> = vec![(start, data.to_vec())];
        for (coff, cdata) in &self.chunks {
            let cend = *coff + cdata.len() as u64;
            pieces = pieces
                .into_iter()
                .flat_map(|(psoff, pdata)| {
                    let pend = psoff + pdata.len() as u64;
                    if cend <= psoff || *coff >= pend {
                        vec![(psoff, pdata)]
                    } else if *coff <= psoff && cend >= pend {
                        Vec::new()
                    } else if *coff > psoff && cend >= pend {
                        vec![(psoff, pdata[..(*coff - psoff) as usize].to_vec())]
                    } else if *coff <= psoff && cend < pend {
                        vec![(cend, pdata[(cend - psoff) as usize..].to_vec())]
                    } else {
                        vec![
                            (psoff, pdata[..(*coff - psoff) as usize].to_vec()),
                            (cend, pdata[(cend - psoff) as usize..].to_vec()),
                        ]
                    }
                })
                .filter(|(_, d)| !d.is_empty())
                .collect();
        }

        let added: usize = pieces.iter().map(|(_, d)| d.len()).sum();
        if self.buffered_bytes() + added > self.cap {
            return Err(Error::Malformed("CRYPTO buffer exceeded (CRYPTO_BUFFER_EXCEEDED)"));
        }
        let became_contiguous = pieces.iter().any(|(psoff, _)| *psoff == self.delivered);
        self.chunks.extend(pieces);
        self.chunks.sort();

        Ok(if added == 0 {
            Pushed::Duplicate
        } else if became_contiguous {
            Pushed::Delivered
        } else {
            Pushed::Buffered
        })
    }

    /// Take the contiguous prefix starting at the delivery point: in-order
    /// bytes, each delivered exactly once (RFC 9000 §7.5).
    pub fn take(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        while let Some(idx) = self
            .chunks
            .iter()
            .position(|(coff, _)| *coff == self.delivered)
        {
            let (_, cdata) = self.chunks.remove(idx);
            self.delivered += cdata.len() as u64;
            out.extend_from_slice(&cdata);
        }
        out
    }
}

impl Default for CryptoBuffer {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crypto_reassembly_out_of_order_and_duplicate_offsets() {
        // Frames arrive out of order and duplicated; the cryptographic
        // protocol sees exactly one in-order stream from offset 0
        // (RFC 9000 §7.5).
        let mut buf = CryptoBuffer::new();

        // Late chunk first: buffered, nothing deliverable.
        assert_eq!(
            buf.push(100, &b"CCCC".to_vec()).unwrap(),
            Pushed::Buffered
        );
        assert!(buf.gap_ahead());
        assert_eq!(buf.buffered_bytes(), 4);
        assert_eq!(buf.delivered(), 0);
        assert!(buf.take().is_empty());

        // The first chunk arrives: 0..100 plus the buffered 100..104 are
        // now contiguous and delivered together, in order.
        let first = vec![0xab; 100];
        assert_eq!(buf.push(0, &first).unwrap(), Pushed::Delivered);
        let out = buf.take();
        assert_eq!(out.len(), 104);
        assert_eq!(&out[..100], &first[..]);
        assert_eq!(&out[100..], b"CCCC");
        assert_eq!(buf.delivered(), 104);
        assert!(!buf.gap_ahead());

        // Exact duplicate of delivered data: discarded, no error.
        assert_eq!(buf.push(0, &first).unwrap(), Pushed::Duplicate);
        assert_eq!(buf.push(50, &vec![0xab; 54]).unwrap(), Pushed::Duplicate);

        // Duplicate of BUFFERED data (identical bytes) is idempotent too.
        assert_eq!(buf.push(104, b"DD").unwrap(), Pushed::Delivered);
        assert_eq!(buf.push(104, b"DD").unwrap(), Pushed::Duplicate);
        assert_eq!(buf.take(), b"DD".to_vec());

        // Data beyond a gap is buffered; a conflicting overlap with
        // buffered data (same offsets, different bytes) is tampering:
        // fail-closed.
        assert_eq!(buf.push(200, b"XYZ").unwrap(), Pushed::Buffered);
        assert!(buf.push(200, b"AB").is_err(), "conflicting buffered overlap must be rejected");
        // Filling the gap 106..200 releases the held "XYZ" in order.
        assert_eq!(buf.push(106, &vec![0x00; 94]).unwrap(), Pushed::Delivered);
        let out = buf.take();
        assert_eq!(out.len(), 97);
        assert_eq!(&out[94..], b"XYZ");
        assert_eq!(buf.delivered(), 203);

        assert_eq!(buf.push(300, b"QQQQ").unwrap(), Pushed::Buffered);
        assert!(buf.push(300, b"RQ").is_err(), "conflicting buffered overlap must be rejected");

        // Empty data is a framing error.
        assert!(buf.push(400, &[]).is_err());

        // The frame parser round-trips: type 0x06 + varints + data.
        let mut wire = vec![0x06];
        wire.extend_from_slice(&crate::varint::to_bytes(300).unwrap());
        wire.extend_from_slice(&crate::varint::to_bytes(4).unwrap());
        wire.extend_from_slice(b"QQQQ");
        let (frame, used) = parse_crypto_frame(&wire).unwrap();
        assert_eq!(used, wire.len());
        assert_eq!(frame.offset, 300);
        assert_eq!(frame.data, b"QQQQ".to_vec());
    }

    #[test]
    fn crypto_reassembly_gap_reported_not_delivered() {
        let mut buf = CryptoBuffer::new();

        // Data lands beyond a gap: it must be BUFFERED, never delivered to
        // the cryptographic protocol (RFC 9000 §7.5 in-order rule).
        assert_eq!(buf.push(10, &b"beyond".to_vec()).unwrap(), Pushed::Buffered);
        assert!(buf.gap_ahead(), "gap must be reported");
        assert_eq!(buf.buffered_bytes(), 6);
        assert_eq!(buf.delivered(), 0);
        assert!(buf.take().is_empty(), "data behind a gap must not be delivered");

        // Partial gap fill still leaves a hole at 0..5.
        assert_eq!(buf.push(5, &b"hole1".to_vec()).unwrap(), Pushed::Buffered);
        assert!(buf.take().is_empty());

        // Filling the hole releases everything at once, in order.
        assert_eq!(buf.push(0, &b"start".to_vec()).unwrap(), Pushed::Delivered);
        let out = buf.take();
        assert_eq!(out, b"starthole1beyond".to_vec());
        assert_eq!(buf.delivered(), 16);
        assert!(!buf.gap_ahead());
        assert_eq!(buf.buffered_bytes(), 0);

        // The §7.5 offset limit is a connection error, fail-closed.
        let err = buf.push((1u64 << 62) - 1, &[0u8; 2]).unwrap_err();
        assert!(err.to_string().contains("FRAME_ENCODING_ERROR"));

        // CRYPTO_BUFFER_EXCEEDED on the cap.
        let mut small = CryptoBuffer::with_cap(8);
        assert_eq!(small.push(4, &[0u8; 4]).unwrap(), Pushed::Buffered);
        let err = small.push(16, &[0u8; 8]).unwrap_err();
        assert!(err.to_string().contains("CRYPTO_BUFFER_EXCEEDED"));
    }
}
