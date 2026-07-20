//! The proprietary `sun.security.provider.KeyProtector` algorithm
//! (OID 1.3.6.1.4.1.42.2.17.1.1) used by JKS to protect private keys.
//!
//! The scheme is a SHA-1 based XOR stream cipher:
//!
//! ```text
//! payload  = salt(20) || ciphertext || check-digest(20)
//! passwd   = UTF-16BE bytes of the password
//! block[0] = SHA1(passwd || salt)
//! block[i] = SHA1(passwd || block[i-1])
//! plain    = ciphertext XOR (block[0] || block[1] || ...)
//! check    = SHA1(passwd || plain)
//! ```
//!
//! The whole payload is wrapped in a PKCS#8 `EncryptedPrivateKeyInfo`.

use sha1::{Digest, Sha1};

use crate::der::{self, Reader, TAG_NULL, TAG_OCTET_STRING, TAG_OID, TAG_SEQUENCE};
use crate::error::{Error, Result};

/// OID 1.3.6.1.4.1.42.2.17.1.1 (Sun proprietary key protector), DER content bytes.
const SUN_KEY_PROTECTOR_OID: &[u8] = &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x2A, 0x02, 0x11, 0x01, 0x01];

const SALT_LEN: usize = 20;
const DIGEST_LEN: usize = 20;

/// Password as Java sees it in this algorithm: UTF-16BE bytes.
fn password_bytes(password: &str) -> Vec<u8> {
    password
        .encode_utf16()
        .flat_map(|u| u.to_be_bytes())
        .collect()
}

fn sha1_concat(a: &[u8], b: &[u8]) -> [u8; DIGEST_LEN] {
    let mut h = Sha1::new();
    h.update(a);
    h.update(b);
    h.finalize().into()
}

/// XOR `data` with the SHA-1 keystream derived from `passwd` and `seed`.
fn xor_keystream(passwd: &[u8], seed: &[u8], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut block: Vec<u8> = seed.to_vec();
    for chunk in data.chunks(DIGEST_LEN) {
        block = sha1_concat(passwd, &block).to_vec();
        out.extend(chunk.iter().zip(&block).map(|(d, k)| d ^ k));
    }
    out
}

/// Decrypt an `EncryptedPrivateKeyInfo` produced by JKS.
///
/// Returns the plaintext PKCS#8 `PrivateKeyInfo` DER.
pub fn decrypt(encrypted_key_info: &[u8], password: &str) -> Result<Vec<u8>> {
    // EncryptedPrivateKeyInfo ::= SEQUENCE { AlgorithmIdentifier, OCTET STRING }
    let mut outer = Reader::new(encrypted_key_info);
    let mut inner = Reader::new(outer.expect(TAG_SEQUENCE)?);
    let mut alg = Reader::new(inner.expect(TAG_SEQUENCE)?);
    let oid = alg.expect(TAG_OID)?;
    let payload = inner.expect(TAG_OCTET_STRING)?;

    if oid != SUN_KEY_PROTECTOR_OID {
        return Err(Error::UnsupportedKeyProtection(der::oid_to_string(oid)));
    }
    if payload.len() < SALT_LEN + DIGEST_LEN {
        return Err(Error::Der("encrypted key payload too short".to_string()));
    }

    let salt = &payload[..SALT_LEN];
    let ciphertext = &payload[SALT_LEN..payload.len() - DIGEST_LEN];
    let check = &payload[payload.len() - DIGEST_LEN..];

    let passwd = password_bytes(password);
    let plain = xor_keystream(&passwd, salt, ciphertext);

    if sha1_concat(&passwd, &plain) != *check {
        return Err(Error::WrongKeyPassword);
    }
    Ok(plain)
}

/// Encrypt a PKCS#8 `PrivateKeyInfo` DER the way JKS does, producing an
/// `EncryptedPrivateKeyInfo` DER.
pub fn encrypt(pkcs8_der: &[u8], password: &str) -> Result<Vec<u8>> {
    let mut salt = [0u8; SALT_LEN];
    getrandom::fill(&mut salt)
        .map_err(|e| Error::Der(format!("failed to obtain random salt: {e}")))?;

    let passwd = password_bytes(password);
    let ciphertext = xor_keystream(&passwd, &salt, pkcs8_der);
    let check = sha1_concat(&passwd, pkcs8_der);

    let mut payload = Vec::with_capacity(SALT_LEN + ciphertext.len() + DIGEST_LEN);
    payload.extend_from_slice(&salt);
    payload.extend_from_slice(&ciphertext);
    payload.extend_from_slice(&check);

    // AlgorithmIdentifier ::= SEQUENCE { OID, NULL } (params NULL, like the JDK).
    let mut alg = Vec::new();
    der::write_tlv(&mut alg, TAG_OID, SUN_KEY_PROTECTOR_OID);
    der::write_tlv(&mut alg, TAG_NULL, &[]);

    let mut body = Vec::new();
    der::write_tlv(&mut body, TAG_SEQUENCE, &alg);
    der::write_tlv(&mut body, TAG_OCTET_STRING, &payload);

    let mut out = Vec::new();
    der::write_tlv(&mut out, TAG_SEQUENCE, &body);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_decrypt_roundtrip() {
        let key = b"not really a key, but any bytes work for the cipher".to_vec();
        let enc = encrypt(&key, "changeit").unwrap();
        assert_eq!(decrypt(&enc, "changeit").unwrap(), key);
    }

    #[test]
    fn wrong_password_detected() {
        let enc = encrypt(b"secret key material", "correct horse").unwrap();
        assert!(matches!(
            decrypt(&enc, "battery staple"),
            Err(Error::WrongKeyPassword)
        ));
    }

    #[test]
    fn foreign_algorithm_rejected() {
        // AlgorithmIdentifier with a different OID (1.2.840.113549.1.5.13, PBES2).
        let pbes2_oid = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x05, 0x0D];
        let mut alg = Vec::new();
        der::write_tlv(&mut alg, TAG_OID, &pbes2_oid);
        let mut body = Vec::new();
        der::write_tlv(&mut body, TAG_SEQUENCE, &alg);
        der::write_tlv(&mut body, TAG_OCTET_STRING, &[0u8; 48]);
        let mut epki = Vec::new();
        der::write_tlv(&mut epki, TAG_SEQUENCE, &body);

        assert!(matches!(
            decrypt(&epki, "pw"),
            Err(Error::UnsupportedKeyProtection(oid)) if oid == "1.2.840.113549.1.5.13"
        ));
    }
}
