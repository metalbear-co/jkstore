//! Pure-Rust support for Java KeyStore (JKS) files — the format created by
//! `keytool` and `java.security.KeyStore` with `KeyStore.getInstance("JKS")`,
//! commonly used for Java trust stores (`cacerts`, `truststore.jks`).
//!
//! Features:
//! * Parse JKS (and structurally JCEKS) keystores, with optional integrity
//!   verification against the store password.
//! * Decrypt JKS private key entries (Sun proprietary key protector) into
//!   standard PKCS#8 DER.
//! * Convert certificates and keys to standard PEM.
//! * Build and serialize new JKS keystores (e.g. PEM bundle → trust store).
//!
//! # Reading a trust store
//!
//! ```no_run
//! let data = std::fs::read("truststore.jks").unwrap();
//! let ks = jkstore::JavaKeyStore::parse_verified(&data, "changeit").unwrap();
//! // All certificates (trusted certs + key entry chains) as one PEM bundle:
//! println!("{}", ks.to_pem());
//! ```
//!
//! # Recovering a private key
//!
//! ```no_run
//! let data = std::fs::read("keystore.jks").unwrap();
//! let ks = jkstore::JavaKeyStore::parse_verified(&data, "changeit").unwrap();
//! for key in ks.private_keys() {
//!     // Standard PKCS#8 "PRIVATE KEY" PEM:
//!     println!("{}", key.decrypt_key_to_pem("changeit").unwrap());
//! }
//! ```
//!
//! # Building a JKS trust store from PEM
//!
//! ```no_run
//! let pem = std::fs::read_to_string("ca-bundle.pem").unwrap();
//! let mut ks = jkstore::JavaKeyStore::new();
//! ks.add_trusted_certs_from_pem(&pem).unwrap();
//! std::fs::write("truststore.jks", ks.to_bytes("changeit").unwrap()).unwrap();
//! ```

mod der;
mod error;
mod keyprotector;
mod mutf8;
pub mod pem;

use std::time::{SystemTime, UNIX_EPOCH};

use sha1::{Digest, Sha1};

pub use error::{Error, Result};
pub use pem::PemBlock;

const MAGIC_JKS: u32 = 0xFEED_FEED;
const MAGIC_JCEKS: u32 = 0xCECE_CECE;
/// Salt mixed into the store integrity digest by the JDK.
const INTEGRITY_SALT: &[u8] = b"Mighty Aphrodite";
const DIGEST_LEN: usize = 20;

const TAG_PRIVATE_KEY: u32 = 1;
const TAG_TRUSTED_CERT: u32 = 2;
/// JCEKS secret key entry (a serialized `SealedObject`).
const TAG_SECRET_KEY: u32 = 3;

/// The concrete on-disk format of a parsed store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreType {
    /// `0xFEEDFEED` — the classic JKS format.
    Jks,
    /// `0xCECECECE` — JCEKS. Same layout; key entries use JCE crypto that
    /// this crate does not decrypt.
    Jceks,
}

/// An X.509 (or other type) certificate stored as raw DER.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Certificate {
    /// The Java certificate factory type, virtually always `"X.509"`.
    pub cert_type: String,
    /// The raw DER-encoded certificate.
    pub der: Vec<u8>,
}

impl Certificate {
    /// Render as a PEM `CERTIFICATE` block.
    pub fn to_pem(&self) -> String {
        pem::encode("CERTIFICATE", &self.der)
    }
}

/// A trusted certificate entry (`KeyStore.TrustedCertificateEntry`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedCertEntry {
    /// Entry alias (Java stores these lowercased).
    pub alias: String,
    /// Creation date, milliseconds since the Unix epoch.
    pub timestamp_ms: u64,
    /// The trusted certificate.
    pub cert: Certificate,
}

/// A private key entry (`KeyStore.PrivateKeyEntry`) with its certificate chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivateKeyEntry {
    /// Entry alias (Java stores these lowercased).
    pub alias: String,
    /// Creation date, milliseconds since the Unix epoch.
    pub timestamp_ms: u64,
    /// The `EncryptedPrivateKeyInfo` DER as stored in the file.
    pub encrypted_key: Vec<u8>,
    /// The certificate chain, leaf first.
    pub chain: Vec<Certificate>,
}

impl PrivateKeyEntry {
    /// Decrypt the private key with its password, returning standard
    /// PKCS#8 `PrivateKeyInfo` DER.
    ///
    /// Only the JKS (Sun proprietary) protection algorithm is supported;
    /// JCEKS-protected keys return [`Error::UnsupportedKeyProtection`].
    pub fn decrypt_key(&self, password: &str) -> Result<Vec<u8>> {
        keyprotector::decrypt(&self.encrypted_key, password)
    }

    /// Decrypt the private key and render it as a PKCS#8 `PRIVATE KEY`
    /// PEM block.
    pub fn decrypt_key_to_pem(&self, password: &str) -> Result<String> {
        Ok(pem::encode("PRIVATE KEY", &self.decrypt_key(password)?))
    }
}

/// A JCEKS secret key entry. Kept as the raw serialized `SealedObject`;
/// decryption is not supported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretKeyEntry {
    /// Entry alias (Java stores these lowercased).
    pub alias: String,
    /// Creation date, milliseconds since the Unix epoch.
    pub timestamp_ms: u64,
    /// The serialized `javax.crypto.SealedObject` bytes.
    pub sealed_object: Vec<u8>,
}

/// One keystore entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Entry {
    TrustedCert(TrustedCertEntry),
    PrivateKey(PrivateKeyEntry),
    SecretKey(SecretKeyEntry),
}

impl Entry {
    /// The entry alias.
    pub fn alias(&self) -> &str {
        match self {
            Entry::TrustedCert(e) => &e.alias,
            Entry::PrivateKey(e) => &e.alias,
            Entry::SecretKey(e) => &e.alias,
        }
    }

    /// Creation date, milliseconds since the Unix epoch.
    pub fn timestamp_ms(&self) -> u64 {
        match self {
            Entry::TrustedCert(e) => e.timestamp_ms,
            Entry::PrivateKey(e) => e.timestamp_ms,
            Entry::SecretKey(e) => e.timestamp_ms,
        }
    }
}

/// An in-memory Java keystore.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JavaKeyStore {
    /// On-disk format this store was read as (new stores are [`StoreType::Jks`]).
    pub store_type: StoreType,
    /// Format version (1 or 2; version 2 records certificate types).
    pub version: u32,
    entries: Vec<Entry>,
}

impl Default for JavaKeyStore {
    fn default() -> Self {
        Self::new()
    }
}

impl JavaKeyStore {
    /// Create an empty JKS keystore (version 2).
    pub fn new() -> Self {
        JavaKeyStore {
            store_type: StoreType::Jks,
            version: 2,
            entries: Vec::new(),
        }
    }

    // ---------------------------------------------------------------- parse

    /// Parse a keystore **without** verifying the integrity digest.
    ///
    /// Useful for trust stores where the password only guards integrity
    /// (contents are public certificates) and may be unknown.
    pub fn parse(data: &[u8]) -> Result<Self> {
        Self::parse_impl(data, None)
    }

    /// Parse a keystore and verify its integrity digest against the store
    /// password, like `KeyStore.load` does when given a password.
    pub fn parse_verified(data: &[u8], store_password: &str) -> Result<Self> {
        Self::parse_impl(data, Some(store_password))
    }

    fn parse_impl(data: &[u8], store_password: Option<&str>) -> Result<Self> {
        let mut r = ByteReader::new(data);

        let magic = r.u32()?;
        let store_type = match magic {
            MAGIC_JKS => StoreType::Jks,
            MAGIC_JCEKS => StoreType::Jceks,
            other => return Err(Error::BadMagic(other)),
        };
        let version = r.u32()?;
        if version != 1 && version != 2 {
            return Err(Error::UnsupportedVersion(version));
        }

        let count = r.u32()?;
        let mut entries = Vec::with_capacity(count.min(1024) as usize);
        for _ in 0..count {
            let tag_offset = r.pos;
            let tag = r.u32()?;
            let alias = mutf8::decode(r.utf()?)?;
            let timestamp_ms = r.u64()?;
            let entry = match tag {
                TAG_PRIVATE_KEY => {
                    let encrypted_key = r.blob()?.to_vec();
                    let chain_len = r.u32()?;
                    let mut chain = Vec::with_capacity(chain_len.min(64) as usize);
                    for _ in 0..chain_len {
                        chain.push(r.certificate(version)?);
                    }
                    Entry::PrivateKey(PrivateKeyEntry {
                        alias,
                        timestamp_ms,
                        encrypted_key,
                        chain,
                    })
                }
                TAG_TRUSTED_CERT => {
                    let cert = r.certificate(version)?;
                    Entry::TrustedCert(TrustedCertEntry {
                        alias,
                        timestamp_ms,
                        cert,
                    })
                }
                TAG_SECRET_KEY if store_type == StoreType::Jceks => {
                    let sealed_object = r.blob()?.to_vec();
                    Entry::SecretKey(SecretKeyEntry {
                        alias,
                        timestamp_ms,
                        sealed_object,
                    })
                }
                other => return Err(Error::UnknownEntryTag(other, tag_offset)),
            };
            entries.push(entry);
        }

        let digest_offset = r.pos;
        let digest = r.bytes(DIGEST_LEN)?;
        if r.pos != data.len() {
            return Err(Error::TrailingData(data.len() - r.pos));
        }
        if let Some(password) = store_password
            && integrity_digest(password, &data[..digest_offset])[..] != *digest
        {
            return Err(Error::IntegrityCheckFailed);
        }

        Ok(JavaKeyStore {
            store_type,
            version,
            entries,
        })
    }

    // ------------------------------------------------------------- accessors

    /// All entries, in file order.
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// Iterate over entry aliases, in file order.
    pub fn aliases(&self) -> impl Iterator<Item = &str> {
        self.entries.iter().map(Entry::alias)
    }

    /// Look up an entry by alias (case-insensitive, like Java).
    pub fn get(&self, alias: &str) -> Option<&Entry> {
        self.entries
            .iter()
            .find(|e| e.alias().eq_ignore_ascii_case(alias))
    }

    /// Iterate over trusted certificate entries.
    pub fn trusted_certs(&self) -> impl Iterator<Item = &TrustedCertEntry> {
        self.entries.iter().filter_map(|e| match e {
            Entry::TrustedCert(t) => Some(t),
            _ => None,
        })
    }

    /// Iterate over private key entries.
    pub fn private_keys(&self) -> impl Iterator<Item = &PrivateKeyEntry> {
        self.entries.iter().filter_map(|e| match e {
            Entry::PrivateKey(k) => Some(k),
            _ => None,
        })
    }

    // ------------------------------------------------------------------ PEM

    /// Render every certificate in the store (trusted certs and key entry
    /// chains) as one PEM bundle, with `# alias` comment lines that PEM
    /// parsers ignore.
    pub fn to_pem(&self) -> String {
        let mut out = String::new();
        for entry in &self.entries {
            match entry {
                Entry::TrustedCert(t) => {
                    out.push_str(&format!("# {} (trusted certificate)\n", t.alias));
                    out.push_str(&t.cert.to_pem());
                }
                Entry::PrivateKey(k) => {
                    for (i, cert) in k.chain.iter().enumerate() {
                        out.push_str(&format!("# {} (certificate chain [{i}])\n", k.alias));
                        out.push_str(&cert.to_pem());
                    }
                }
                Entry::SecretKey(_) => {}
            }
        }
        out
    }

    /// Like [`to_pem`](Self::to_pem), but also decrypts each private key
    /// entry with `key_password` and includes it as a `PRIVATE KEY` block
    /// before its chain.
    pub fn to_pem_with_keys(&self, key_password: &str) -> Result<String> {
        let mut out = String::new();
        for entry in &self.entries {
            match entry {
                Entry::TrustedCert(t) => {
                    out.push_str(&format!("# {} (trusted certificate)\n", t.alias));
                    out.push_str(&t.cert.to_pem());
                }
                Entry::PrivateKey(k) => {
                    out.push_str(&format!("# {} (private key)\n", k.alias));
                    out.push_str(&k.decrypt_key_to_pem(key_password)?);
                    for (i, cert) in k.chain.iter().enumerate() {
                        out.push_str(&format!("# {} (certificate chain [{i}])\n", k.alias));
                        out.push_str(&cert.to_pem());
                    }
                }
                Entry::SecretKey(_) => {}
            }
        }
        Ok(out)
    }

    // ---------------------------------------------------------------- build

    /// Add (or replace) a trusted certificate entry from DER bytes.
    /// The alias is lowercased, matching Java behavior.
    pub fn add_trusted_cert(&mut self, alias: &str, cert_der: Vec<u8>) {
        self.insert(Entry::TrustedCert(TrustedCertEntry {
            alias: alias.to_lowercase(),
            timestamp_ms: now_ms(),
            cert: Certificate {
                cert_type: "X.509".to_string(),
                der: cert_der,
            },
        }));
    }

    /// Add every `CERTIFICATE` block of a PEM bundle as a trusted
    /// certificate entry, aliased `cert0`, `cert1`, … (first free index).
    /// Returns the number of certificates added.
    pub fn add_trusted_certs_from_pem(&mut self, pem_text: &str) -> Result<usize> {
        let blocks = pem::parse(pem_text)?;
        let mut added = 0;
        let mut next_index = 0;
        for block in blocks {
            if block.label == "CERTIFICATE" {
                let alias = loop {
                    let candidate = format!("cert{next_index}");
                    next_index += 1;
                    if self.get(&candidate).is_none() {
                        break candidate;
                    }
                };
                self.add_trusted_cert(&alias, block.der);
                added += 1;
            }
        }
        Ok(added)
    }

    /// Add (or replace) a private key entry. `pkcs8_der` is an unencrypted
    /// PKCS#8 `PrivateKeyInfo`; it is encrypted with `key_password` using
    /// the standard JKS key protector. `chain_der` is the certificate
    /// chain in DER, leaf first. The alias is lowercased, matching Java.
    pub fn add_private_key(
        &mut self,
        alias: &str,
        pkcs8_der: &[u8],
        chain_der: Vec<Vec<u8>>,
        key_password: &str,
    ) -> Result<()> {
        let encrypted_key = keyprotector::encrypt(pkcs8_der, key_password)?;
        self.insert(Entry::PrivateKey(PrivateKeyEntry {
            alias: alias.to_lowercase(),
            timestamp_ms: now_ms(),
            encrypted_key,
            chain: chain_der
                .into_iter()
                .map(|der| Certificate {
                    cert_type: "X.509".to_string(),
                    der,
                })
                .collect(),
        }));
        Ok(())
    }

    fn insert(&mut self, entry: Entry) {
        self.entries
            .retain(|e| !e.alias().eq_ignore_ascii_case(entry.alias()));
        self.entries.push(entry);
    }

    // ------------------------------------------------------------- serialize

    /// Serialize as a JKS file (version 2), signed with `store_password`.
    ///
    /// The result loads in Java with
    /// `KeyStore.getInstance("JKS").load(stream, storePassword)`.
    pub fn to_bytes(&self, store_password: &str) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        push_u32(&mut out, MAGIC_JKS);
        push_u32(&mut out, 2);
        push_u32(
            &mut out,
            u32::try_from(self.entries.len()).expect("entry count fits u32"),
        );

        for entry in &self.entries {
            match entry {
                Entry::TrustedCert(t) => {
                    push_u32(&mut out, TAG_TRUSTED_CERT);
                    push_utf(&mut out, "alias", &t.alias)?;
                    push_u64(&mut out, t.timestamp_ms);
                    push_cert(&mut out, &t.cert)?;
                }
                Entry::PrivateKey(k) => {
                    push_u32(&mut out, TAG_PRIVATE_KEY);
                    push_utf(&mut out, "alias", &k.alias)?;
                    push_u64(&mut out, k.timestamp_ms);
                    push_u32(
                        &mut out,
                        u32::try_from(k.encrypted_key.len()).expect("key fits u32"),
                    );
                    out.extend_from_slice(&k.encrypted_key);
                    push_u32(
                        &mut out,
                        u32::try_from(k.chain.len()).expect("chain fits u32"),
                    );
                    for cert in &k.chain {
                        push_cert(&mut out, cert)?;
                    }
                }
                Entry::SecretKey(_) => {
                    // Secret key entries only exist in JCEKS, which we don't write.
                    return Err(Error::UnsupportedKeyProtection(
                        "cannot write JCEKS secret key entries to a JKS file".to_string(),
                    ));
                }
            }
        }

        let digest = integrity_digest(store_password, &out);
        out.extend_from_slice(&digest);
        Ok(out)
    }
}

/// SHA1(password_utf16be || "Mighty Aphrodite" || data) — the store
/// integrity digest computed by the JDK.
fn integrity_digest(password: &str, data: &[u8]) -> [u8; DIGEST_LEN] {
    let mut h = Sha1::new();
    for unit in password.encode_utf16() {
        h.update(unit.to_be_bytes());
    }
    h.update(INTEGRITY_SALT);
    h.update(data);
    h.finalize().into()
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

// ------------------------------------------------------------ raw big-endian IO

struct ByteReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> ByteReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        ByteReader { data, pos: 0 }
    }

    fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|&e| e <= self.data.len())
            .ok_or(Error::UnexpectedEof(self.pos))?;
        let out = &self.data[self.pos..end];
        self.pos = end;
        Ok(out)
    }

    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.bytes(2)?.try_into().unwrap()))
    }

    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.bytes(4)?.try_into().unwrap()))
    }

    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.bytes(8)?.try_into().unwrap()))
    }

    /// `DataInputStream.readUTF` payload: u16 length + modified UTF-8 bytes.
    fn utf(&mut self) -> Result<&'a [u8]> {
        let len = self.u16()? as usize;
        self.bytes(len)
    }

    /// u32 length + bytes.
    fn blob(&mut self) -> Result<&'a [u8]> {
        let len = self.u32()? as usize;
        self.bytes(len)
    }

    /// A certificate: version 2 prefixes the type string, version 1 is
    /// implicitly X.509.
    fn certificate(&mut self, version: u32) -> Result<Certificate> {
        let cert_type = if version == 2 {
            mutf8::decode(self.utf()?)?
        } else {
            "X.509".to_string()
        };
        Ok(Certificate {
            cert_type,
            der: self.blob()?.to_vec(),
        })
    }
}

fn push_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn push_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_be_bytes());
}

/// Writes a `DataOutputStream.writeUTF` field: modified UTF-8 behind a `u16`
/// length. `field` names what is being written, so an over-long one reports
/// which string it was. Encoding can grow a string (a NUL takes two bytes, a
/// supplementary character six), so the limit is checked after encoding.
fn push_utf(out: &mut Vec<u8>, field: &'static str, s: &str) -> Result<()> {
    let bytes = mutf8::encode(s);
    let len = u16::try_from(bytes.len()).map_err(|_| Error::StringTooLong(field, bytes.len()))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&bytes);
    Ok(())
}

fn push_cert(out: &mut Vec<u8>, cert: &Certificate) -> Result<()> {
    push_utf(out, "certificate type", &cert.cert_type)?;
    push_u32(out, u32::try_from(cert.der.len()).expect("cert fits u32"));
    out.extend_from_slice(&cert.der);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_cert(seed: u8) -> Vec<u8> {
        (0..64).map(|i| seed.wrapping_add(i)).collect()
    }

    #[test]
    fn build_serialize_parse_roundtrip() {
        let mut ks = JavaKeyStore::new();
        ks.add_trusted_cert("Root-CA", fake_cert(1));
        ks.add_private_key(
            "server",
            b"pkcs8 bytes here",
            vec![fake_cert(2), fake_cert(3)],
            "kp",
        )
        .unwrap();

        let bytes = ks.to_bytes("storepass").unwrap();
        let parsed = JavaKeyStore::parse_verified(&bytes, "storepass").unwrap();

        assert_eq!(parsed.store_type, StoreType::Jks);
        assert_eq!(parsed.version, 2);
        assert_eq!(
            parsed.aliases().collect::<Vec<_>>(),
            vec!["root-ca", "server"]
        );

        let Entry::TrustedCert(t) = parsed.get("ROOT-CA").unwrap() else {
            panic!("expected trusted cert");
        };
        assert_eq!(t.cert.der, fake_cert(1));
        assert_eq!(t.cert.cert_type, "X.509");

        let Entry::PrivateKey(k) = parsed.get("server").unwrap() else {
            panic!("expected private key");
        };
        assert_eq!(k.chain.len(), 2);
        assert_eq!(k.decrypt_key("kp").unwrap(), b"pkcs8 bytes here");
        assert!(matches!(
            k.decrypt_key("wrong"),
            Err(Error::WrongKeyPassword)
        ));
    }

    #[test]
    fn wrong_store_password_fails_integrity() {
        let mut ks = JavaKeyStore::new();
        ks.add_trusted_cert("a", fake_cert(7));
        let bytes = ks.to_bytes("right").unwrap();

        assert!(matches!(
            JavaKeyStore::parse_verified(&bytes, "wrong"),
            Err(Error::IntegrityCheckFailed)
        ));
        // Unverified parse still works (trust store with unknown password).
        assert_eq!(JavaKeyStore::parse(&bytes).unwrap().entries().len(), 1);
    }

    #[test]
    fn corrupted_file_fails_integrity() {
        let mut ks = JavaKeyStore::new();
        ks.add_trusted_cert("a", fake_cert(7));
        let mut bytes = ks.to_bytes("pw").unwrap();
        let mid = bytes.len() / 2;
        bytes[mid] ^= 0xFF;
        assert!(matches!(
            JavaKeyStore::parse_verified(&bytes, "pw"),
            Err(Error::IntegrityCheckFailed)
        ));
    }

    #[test]
    fn replace_same_alias() {
        let mut ks = JavaKeyStore::new();
        ks.add_trusted_cert("dup", fake_cert(1));
        ks.add_trusted_cert("DUP", fake_cert(2));
        assert_eq!(ks.entries().len(), 1);
        let Entry::TrustedCert(t) = ks.get("dup").unwrap() else {
            panic!()
        };
        assert_eq!(t.cert.der, fake_cert(2));
    }

    /// The builders take any alias, so the length limit can only be enforced
    /// when the store is written - through the `Result`, not a panic.
    #[test]
    fn oversized_alias_reported_as_an_error() {
        let too_long = "a".repeat(usize::from(u16::MAX) + 1);
        let mut ks = JavaKeyStore::new();
        ks.add_trusted_cert(&too_long, fake_cert(1));

        let error = ks.to_bytes("pw").unwrap_err();

        assert!(
            matches!(error, Error::StringTooLong("alias", len) if len == too_long.len()),
            "{error:?}",
        );
    }

    #[test]
    fn longest_allowed_alias_serializes() {
        let alias = "a".repeat(u16::MAX.into());
        let mut ks = JavaKeyStore::new();
        ks.add_trusted_cert(&alias, fake_cert(1));

        let bytes = ks
            .to_bytes("pw")
            .expect("the alias is exactly at the limit");

        let parsed = JavaKeyStore::parse_verified(&bytes, "pw").unwrap();
        assert_eq!(parsed.aliases().collect::<Vec<_>>(), vec![alias.as_str()]);
    }

    #[test]
    fn bad_magic_rejected() {
        let err = JavaKeyStore::parse(&[0x50, 0x4B, 0x03, 0x04, 0, 0, 0, 2]).unwrap_err();
        assert!(matches!(err, Error::BadMagic(0x504B0304)));
    }

    #[test]
    fn truncated_file_rejected() {
        let mut ks = JavaKeyStore::new();
        ks.add_trusted_cert("a", fake_cert(1));
        let bytes = ks.to_bytes("pw").unwrap();
        assert!(JavaKeyStore::parse(&bytes[..bytes.len() - 25]).is_err());
    }

    #[test]
    fn trailing_data_rejected() {
        let mut ks = JavaKeyStore::new();
        ks.add_trusted_cert("a", fake_cert(1));
        let mut bytes = ks.to_bytes("pw").unwrap();
        bytes.push(0);
        assert!(matches!(
            JavaKeyStore::parse(&bytes),
            Err(Error::TrailingData(1))
        ));
    }

    #[test]
    fn pem_bundle_roundtrip() {
        let mut ks = JavaKeyStore::new();
        ks.add_trusted_cert("one", fake_cert(1));
        ks.add_trusted_cert("two", fake_cert(2));
        let bundle = ks.to_pem();

        let mut ks2 = JavaKeyStore::new();
        assert_eq!(ks2.add_trusted_certs_from_pem(&bundle).unwrap(), 2);
        let ders: Vec<_> = ks2.trusted_certs().map(|t| t.cert.der.clone()).collect();
        assert_eq!(ders, vec![fake_cert(1), fake_cert(2)]);
    }
}
