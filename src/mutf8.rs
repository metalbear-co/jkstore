//! Java "modified UTF-8" as produced by `DataOutputStream.writeUTF` and
//! consumed by `DataInputStream.readUTF`.
//!
//! Differences from standard UTF-8:
//! * `U+0000` is encoded as the two bytes `C0 80`.
//! * Characters outside the BMP are encoded as CESU-8: each UTF-16
//!   surrogate is encoded independently as a 3-byte sequence.

use crate::error::{Error, Result};

/// Decode Java modified UTF-8 bytes into a Rust string.
pub fn decode(bytes: &[u8]) -> Result<String> {
    let mut units: Vec<u16> = Vec::with_capacity(bytes.len());
    let mut i = 0;

    let cont = |b: u8, at: usize| -> Result<u16> {
        if b & 0xC0 == 0x80 {
            Ok((b & 0x3F) as u16)
        } else {
            Err(Error::InvalidUtf(format!(
                "invalid continuation byte {b:#04x} at index {at}"
            )))
        }
    };

    while i < bytes.len() {
        let b0 = bytes[i];
        match b0 {
            // Single byte. Strict modified UTF-8 never emits 0x00, but be
            // lenient and accept it as NUL when reading.
            0x00..=0x7F => {
                units.push(b0 as u16);
                i += 1;
            }
            // Two bytes.
            0xC0..=0xDF => {
                let b1 = *bytes
                    .get(i + 1)
                    .ok_or_else(|| Error::InvalidUtf(format!("truncated sequence at index {i}")))?;
                units.push(((b0 as u16 & 0x1F) << 6) | cont(b1, i + 1)?);
                i += 2;
            }
            // Three bytes (including CESU-8 surrogate halves).
            0xE0..=0xEF => {
                if i + 2 >= bytes.len() {
                    return Err(Error::InvalidUtf(format!(
                        "truncated sequence at index {i}"
                    )));
                }
                let (b1, b2) = (bytes[i + 1], bytes[i + 2]);
                units.push(((b0 as u16 & 0x0F) << 12) | (cont(b1, i + 1)? << 6) | cont(b2, i + 2)?);
                i += 3;
            }
            _ => {
                return Err(Error::InvalidUtf(format!(
                    "invalid leading byte {b0:#04x} at index {i}"
                )));
            }
        }
    }

    String::from_utf16(&units).map_err(|_| Error::InvalidUtf("unpaired surrogate".to_string()))
}

/// Encode a Rust string as Java modified UTF-8 bytes.
pub fn encode(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    for unit in s.encode_utf16() {
        match unit {
            0x0001..=0x007F => out.push(unit as u8),
            0x0000 | 0x0080..=0x07FF => {
                out.push(0xC0 | (unit >> 6) as u8);
                out.push(0x80 | (unit & 0x3F) as u8);
            }
            _ => {
                out.push(0xE0 | (unit >> 12) as u8);
                out.push(0x80 | ((unit >> 6) & 0x3F) as u8);
                out.push(0x80 | (unit & 0x3F) as u8);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ascii_roundtrip() {
        let s = "my-alias_123";
        assert_eq!(decode(&encode(s)).unwrap(), s);
    }

    #[test]
    fn nul_is_two_bytes() {
        assert_eq!(encode("\0"), vec![0xC0, 0x80]);
        assert_eq!(decode(&[0xC0, 0x80]).unwrap(), "\0");
    }

    #[test]
    fn bmp_and_supplementary_roundtrip() {
        // "héllo" + snowman + emoji (outside BMP, becomes CESU-8).
        let s = "héllo ☃ 🦀";
        assert_eq!(decode(&encode(s)).unwrap(), s);
    }

    #[test]
    fn rejects_invalid_leading_byte() {
        assert!(decode(&[0xF0, 0x9F, 0xA6, 0x80]).is_err()); // plain UTF-8 4-byte seq
    }
}
