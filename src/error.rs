use thiserror::Error;

/// Errors produced while reading, writing or converting keystores.
#[derive(Debug, Error)]
pub enum Error {
    /// The file does not start with a known keystore magic number.
    #[error("not a JKS/JCEKS keystore (bad magic number {0:#010x})")]
    BadMagic(u32),

    /// The keystore version is not 1 or 2.
    #[error("unsupported keystore version {0}")]
    UnsupportedVersion(u32),

    /// An entry has an unknown tag.
    #[error("unknown keystore entry tag {0} at offset {1}")]
    UnknownEntryTag(u32, usize),

    /// The input ended before a complete structure could be read.
    #[error("unexpected end of data at offset {0}")]
    UnexpectedEof(usize),

    /// Extra bytes were found after the keystore digest.
    #[error("{0} trailing bytes after keystore digest")]
    TrailingData(usize),

    /// An alias was not valid Java modified UTF-8.
    #[error("invalid modified UTF-8 string: {0}")]
    InvalidUtf(String),

    /// A string does not fit the `u16` length prefix the format gives it.
    /// Aliases are the realistic case; certificate types are always short.
    #[error("{0} takes {1} bytes in modified UTF-8, over the 65535 a keystore can hold")]
    StringTooLong(&'static str, usize),

    /// The keystore integrity digest did not match (wrong store password
    /// or corrupted file).
    #[error("keystore integrity check failed: wrong password or corrupted file")]
    IntegrityCheckFailed,

    /// A private key could not be recovered with the given password.
    #[error("cannot recover private key: wrong password or corrupted entry")]
    WrongKeyPassword,

    /// The private key is protected with an algorithm this crate cannot
    /// decrypt (e.g. a JCEKS `SealedObject`).
    #[error("unsupported key protection algorithm (OID {0})")]
    UnsupportedKeyProtection(String),

    /// Malformed DER while reading an `EncryptedPrivateKeyInfo`.
    #[error("malformed DER: {0}")]
    Der(String),

    /// Malformed PEM input.
    #[error("malformed PEM: {0}")]
    Pem(String),
}

pub type Result<T> = std::result::Result<T, Error>;
