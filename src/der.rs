//! Minimal DER read/write support — just enough to handle the
//! `EncryptedPrivateKeyInfo` structure JKS wraps private keys in:
//!
//! ```text
//! EncryptedPrivateKeyInfo ::= SEQUENCE {
//!     encryptionAlgorithm  AlgorithmIdentifier,  -- SEQUENCE { OID, params? }
//!     encryptedData        OCTET STRING
//! }
//! ```

use crate::error::{Error, Result};

pub const TAG_SEQUENCE: u8 = 0x30;
pub const TAG_OID: u8 = 0x06;
pub const TAG_OCTET_STRING: u8 = 0x04;
pub const TAG_NULL: u8 = 0x05;

pub struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Reader { data, pos: 0 }
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.pos >= self.data.len()
    }

    fn byte(&mut self) -> Result<u8> {
        let b = *self
            .data
            .get(self.pos)
            .ok_or_else(|| Error::Der("truncated".to_string()))?;
        self.pos += 1;
        Ok(b)
    }

    /// Read one TLV, returning `(tag, value)`.
    pub fn read_tlv(&mut self) -> Result<(u8, &'a [u8])> {
        let tag = self.byte()?;
        let first = self.byte()?;
        let len = if first < 0x80 {
            first as usize
        } else {
            let n = (first & 0x7F) as usize;
            if n == 0 || n > 4 {
                return Err(Error::Der(format!("unsupported length-of-length {n}")));
            }
            let mut len = 0usize;
            for _ in 0..n {
                len = (len << 8) | self.byte()? as usize;
            }
            len
        };
        let end = self
            .pos
            .checked_add(len)
            .filter(|&e| e <= self.data.len())
            .ok_or_else(|| Error::Der("length overruns input".to_string()))?;
        let value = &self.data[self.pos..end];
        self.pos = end;
        Ok((tag, value))
    }

    /// Read one TLV and require a specific tag.
    pub fn expect(&mut self, tag: u8) -> Result<&'a [u8]> {
        let (t, v) = self.read_tlv()?;
        if t != tag {
            return Err(Error::Der(format!(
                "expected tag {tag:#04x}, found {t:#04x}"
            )));
        }
        Ok(v)
    }
}

/// Append a TLV with `tag` and `content` to `out`.
pub fn write_tlv(out: &mut Vec<u8>, tag: u8, content: &[u8]) {
    out.push(tag);
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let skip = bytes.iter().take_while(|&&b| b == 0).count();
        out.push(0x80 | (bytes.len() - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
    out.extend_from_slice(content);
}

/// Render OID content bytes as dotted-decimal for error messages.
pub fn oid_to_string(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return "<empty>".to_string();
    }
    let mut parts = vec![(bytes[0] / 40).to_string(), (bytes[0] % 40).to_string()];
    let mut acc: u64 = 0;
    for &b in &bytes[1..] {
        acc = (acc << 7) | (b & 0x7F) as u64;
        if b & 0x80 == 0 {
            parts.push(acc.to_string());
            acc = 0;
        }
    }
    parts.join(".")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tlv_roundtrip_short_and_long() {
        for size in [0usize, 1, 127, 128, 255, 256, 70_000] {
            let content = vec![0xAB; size];
            let mut buf = Vec::new();
            write_tlv(&mut buf, TAG_OCTET_STRING, &content);
            let mut r = Reader::new(&buf);
            let (tag, value) = r.read_tlv().unwrap();
            assert_eq!(tag, TAG_OCTET_STRING);
            assert_eq!(value, &content[..]);
            assert!(r.is_empty());
        }
    }

    #[test]
    fn oid_formatting() {
        // 1.3.6.1.4.1.42.2.17.1.1
        let oid = [0x2B, 0x06, 0x01, 0x04, 0x01, 0x2A, 0x02, 0x11, 0x01, 0x01];
        assert_eq!(oid_to_string(&oid), "1.3.6.1.4.1.42.2.17.1.1");
    }

    #[test]
    fn overrun_length_rejected() {
        let mut r = Reader::new(&[0x04, 0x05, 0x01]);
        assert!(r.read_tlv().is_err());
    }
}
