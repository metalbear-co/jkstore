//! PEM encoding and decoding (RFC 7468 style).

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;

use crate::error::{Error, Result};

/// A single decoded PEM block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PemBlock {
    /// The label, e.g. `CERTIFICATE` or `PRIVATE KEY`.
    pub label: String,
    /// The decoded DER contents.
    pub der: Vec<u8>,
}

/// Encode DER bytes as a PEM block with the given label, 64 chars per line.
pub fn encode(label: &str, der: &[u8]) -> String {
    let b64 = B64.encode(der);
    let mut out = String::with_capacity(b64.len() + b64.len() / 64 + 2 * label.len() + 32);
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).expect("base64 is ASCII"));
        out.push('\n');
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out
}

/// Parse all PEM blocks from a text, ignoring any surrounding text
/// (comments, headers between blocks, etc.).
pub fn parse(text: &str) -> Result<Vec<PemBlock>> {
    let mut blocks = Vec::new();
    let mut label: Option<String> = None;
    let mut b64 = String::new();

    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("-----BEGIN ") {
            let name = rest
                .strip_suffix("-----")
                .ok_or_else(|| Error::Pem(format!("malformed BEGIN line: {line:?}")))?;
            if label.is_some() {
                return Err(Error::Pem("BEGIN inside another block".to_string()));
            }
            label = Some(name.to_string());
            b64.clear();
        } else if let Some(rest) = line.strip_prefix("-----END ") {
            let name = rest
                .strip_suffix("-----")
                .ok_or_else(|| Error::Pem(format!("malformed END line: {line:?}")))?;
            match label.take() {
                Some(l) if l == name => {
                    let der = B64
                        .decode(&b64)
                        .map_err(|e| Error::Pem(format!("invalid base64 in {l}: {e}")))?;
                    blocks.push(PemBlock { label: l, der });
                }
                Some(l) => {
                    return Err(Error::Pem(format!(
                        "END {name:?} does not match BEGIN {l:?}"
                    )));
                }
                None => return Err(Error::Pem("END without BEGIN".to_string())),
            }
        } else if label.is_some() {
            b64.push_str(line);
        }
    }

    if let Some(l) = label {
        return Err(Error::Pem(format!("unterminated block {l:?}")));
    }
    Ok(blocks)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let der: Vec<u8> = (0..=255).collect();
        let pem = encode("CERTIFICATE", &der);
        let blocks = parse(&pem).unwrap();
        assert_eq!(
            blocks,
            vec![PemBlock {
                label: "CERTIFICATE".into(),
                der
            }]
        );
    }

    #[test]
    fn ignores_surrounding_text() {
        let pem = format!(
            "# comment\nsubject=CN=x\n{}\ntrailing garbage\n{}",
            encode("CERTIFICATE", b"aaa"),
            encode("PRIVATE KEY", b"bbb"),
        );
        let blocks = parse(&pem).unwrap();
        assert_eq!(blocks.len(), 2);
        assert_eq!(blocks[0].label, "CERTIFICATE");
        assert_eq!(blocks[1].label, "PRIVATE KEY");
    }

    #[test]
    fn unterminated_block_rejected() {
        assert!(parse("-----BEGIN CERTIFICATE-----\nAAAA\n").is_err());
    }
}
