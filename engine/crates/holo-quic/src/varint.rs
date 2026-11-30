//! The QUIC variable-length integer codec (RFC 9000 §16).
//!
//! A varint reserves the two most significant bits of the first byte to
//! declare its encoding length (00 → 1 byte / 6-bit value, 01 → 2 bytes /
//! 14-bit, 10 → 4 bytes / 30-bit, 11 → 8 bytes / 62-bit). The representable
//! range is 0 ..= 2^62-1.
//!
//! Encode-side is always minimal; decode-side accepts a value in any of its
//! four declared-length forms (RFC 9000 §16 defines no receive-side
//! minimality rule).

use crate::{Error, Result};

/// Returns the number of bytes the minimal encoding of `v` uses,
/// or `None` if `v` exceeds the 62-bit range.
pub fn encoded_len(v: u64) -> Option<usize> {
    if v > MAX {
        None
    } else if v <= 0x3f {
        Some(1)
    } else if v <= 0x3fff {
        Some(2)
    } else if v <= 0x3fff_ffff {
        Some(4)
    } else {
        Some(8)
    }
}

/// The maximum value representable by a QUIC varint (2^62 - 1).
pub const MAX: u64 = (1 << 62) - 1;

/// Appends the minimal varint encoding of `v` to `out`.
///
/// Returns `Error::Malformed` if `v` exceeds the 62-bit range.
pub fn encode(v: u64, out: &mut Vec<u8>) -> Result<()> {
    let len = encoded_len(v).ok_or(Error::Malformed("varint value exceeds 2^62-1"))?;
    match len {
        1 => out.push(v as u8),
        2 => out.extend_from_slice(&(v as u16 | 0x4000).to_be_bytes()),
        4 => out.extend_from_slice(&(v as u32 | 0x8000_0000).to_be_bytes()),
        _ => out.extend_from_slice(&(v | 0xC000_0000_0000_0000).to_be_bytes()),
    }
    Ok(())
}

/// Convenience: the minimal encoding as a `Vec<u8>`.
pub fn to_bytes(v: u64) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(8);
    encode(v, &mut out)?;
    Ok(out)
}

/// Decodes one varint from the front of `buf`, returning
/// `(value, bytes_consumed)`.
///
/// Accepts any declared-length form (including non-minimal); rejects
/// truncated input without panicking.
pub fn decode(buf: &[u8]) -> Result<(u64, usize)> {
    let first = *buf.first().ok_or(Error::Truncated)?;
    let len = match first >> 6 {
        0 => 1,
        1 => 2,
        2 => 4,
        _ => 8,
    };
    if buf.len() < len {
        return Err(Error::Truncated);
    }
    let mut raw = [0u8; 8];
    raw[8 - len..].copy_from_slice(&buf[..len]);
    let v = u64::from_be_bytes(raw) & mask(len);
    Ok((v, len))
}

/// Decodes one varint at `offset`, returning `(value, bytes_consumed)`.
pub fn decode_at(buf: &[u8], offset: usize) -> Result<(u64, usize)> {
    let rest = buf.get(offset..).ok_or(Error::Truncated)?;
    decode(rest)
}

fn mask(len: usize) -> u64 {
    match len {
        1 => 0x3f,
        2 => 0x3fff,
        4 => 0x3fff_ffff,
        _ => 0x3fff_ffff_ffff_ffff,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_roundtrip_all_four_length_forms() {
        let cases: [(u64, usize); 8] = [
            (0, 1),
            (63, 1),
            (64, 2),
            (16_383, 2),
            (16_384, 4),
            (1_073_741_823, 4),
            (1_073_741_824, 8),
            (MAX, 8),
        ];
        for (v, len) in cases {
            assert_eq!(encoded_len(v), Some(len), "encoded_len({v})");
            let bytes = to_bytes(v).expect("encodable");
            assert_eq!(bytes.len(), len, "byte count for {v}");
            let (decoded, used) = decode(&bytes).expect("decodable");
            assert_eq!(decoded, v, "roundtrip {v}");
            assert_eq!(used, len, "consumed for {v}");
        }
    }

    #[test]
    fn varint_rfc9000_section16_examples() {
        for (bytes, value) in [
            (&[0x7b, 0xbd][..], 15_293),
            (&[0x9d, 0x7f, 0x3e, 0x7d], 494_878_333),
            (
                &[0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xd8, 0x89],
                151_288_809_941_948_553,
            ),
        ] {
            let (v, used) = decode(bytes).expect("decodable");
            assert_eq!(v, value, "value of {}", hex(bytes));
            assert_eq!(used, bytes.len());
            assert_eq!(to_bytes(value).expect("encodable"), bytes, "re-encode");
        }
    }

    #[test]
    fn varint_encoder_is_minimal() {
        for v in [0u64, 63, 64, 16_383, 16_384, 1_073_741_823, 1_073_741_824, MAX] {
            let bytes = to_bytes(v).expect("encodable");
            let (decoded, used) = decode(&bytes).expect("decodable");
            assert_eq!(decoded, v);
            assert_eq!(used, bytes.len());
            assert!(encoded_len(v).unwrap() == bytes.len());
        }
        assert_eq!(to_bytes(63).unwrap(), vec![0x3f]);
        assert_eq!(to_bytes(64).unwrap(), vec![0x40, 0x40]);
    }

    #[test]
    fn varint_decode_rejects_truncated() {
        assert_eq!(decode(&[]), Err(Error::Truncated));
        assert_eq!(decode(&[0x7b]), Err(Error::Truncated));
        assert_eq!(decode(&[0x9d, 0x7f]), Err(Error::Truncated));
        assert_eq!(decode(&[0xc2, 0x19]), Err(Error::Truncated));
        assert_eq!(decode_at(&[0x40], 1), Err(Error::Truncated));
        assert_eq!(to_bytes(MAX + 1), Err(Error::Malformed("varint value exceeds 2^62-1")));
        assert_eq!(encoded_len(MAX + 1), None);
    }

    #[test]
    fn varint_decode_allows_declared_length_forms() {
        let (v, used) = decode(&[0x40, 0x40]).expect("2-byte form of 64");
        assert_eq!((v, used), (64, 2));
        let (v, used) = decode(&[0x80, 0x00, 0x00, 0x40]).expect("4-byte form of 64");
        assert_eq!((v, used), (64, 4));
        let eight = [0xc0, 0, 0, 0, 0, 0, 0, 0x40];
        let (v, used) = decode(&eight).expect("8-byte form of 64");
        assert_eq!((v, used), (64, 8));
        let (v, used) = decode(&[0x40, 0x40, 0xff]).expect("stops after declared length");
        assert_eq!((v, used), (64, 2));
        assert_eq!(v, decode_at(&[0x00, 0x40, 0x40], 1).unwrap().0);
    }

    #[test]
    fn varint_trailing_bytes_do_not_confuse_decode() {
        let mut buf = to_bytes(494_878_333).expect("encodable");
        buf.extend_from_slice(&[0xde, 0xad]);
        let (v, used) = decode(&buf).expect("decodable");
        assert_eq!((v, used), (494_878_333, 4));
        assert_eq!(&buf[used..], &[0xde, 0xad]);
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
}
