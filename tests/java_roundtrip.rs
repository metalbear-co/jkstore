//! End-to-end interop with a real JDK: keystores written by this crate must
//! load in `keytool`, including private keys encrypted with our
//! implementation of the Sun key protector.
//!
//! Skipped silently when `keytool` is not on PATH.

use std::process::Command;

use jkstore::JavaKeyStore;

const KEYSTORE: &[u8] = include_bytes!("fixtures/keystore.jks");

fn keytool_available() -> bool {
    Command::new("keytool").arg("-help").output().is_ok()
}

#[test]
fn keytool_reads_rust_written_store() {
    if !keytool_available() {
        eprintln!("keytool not found; skipping");
        return;
    }
    let dir = std::env::temp_dir().join(format!("jkstore-interop-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();

    // Take the keytool-made keystore, decrypt its RSA key in Rust, and
    // rebuild a brand-new JKS entirely from Rust with fresh encryption
    // and a different password.
    let src = JavaKeyStore::parse_verified(KEYSTORE, "changeit").unwrap();
    let server = src.private_keys().find(|k| k.alias == "server").unwrap();
    let pkcs8 = server.decrypt_key("changeit").unwrap();
    let chain: Vec<Vec<u8>> = server.chain.iter().map(|c| c.der.clone()).collect();

    let mut out = JavaKeyStore::new();
    out.add_private_key("rustkey", &pkcs8, chain, "rust-key-pw")
        .unwrap();
    out.add_trusted_cert("rusttrust", server.chain[0].der.clone());
    let jks_path = dir.join("rust-made.jks");
    std::fs::write(&jks_path, out.to_bytes("rust-store-pw").unwrap()).unwrap();

    // 1. keytool lists both entries.
    let list = Command::new("keytool")
        .args(["-list", "-keystore"])
        .arg(&jks_path)
        .args(["-storepass", "rust-store-pw"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&list.stdout);
    assert!(list.status.success(), "keytool -list failed: {stdout}");
    assert!(
        stdout.contains("rustkey") && stdout.contains("PrivateKeyEntry"),
        "{stdout}"
    );
    assert!(
        stdout.contains("rusttrust") && stdout.contains("trustedCertEntry"),
        "{stdout}"
    );

    // 2. Migrating to PKCS12 forces Java to actually DECRYPT the private
    //    key we encrypted — proving key-protector compatibility.
    let p12_path = dir.join("migrated.p12");
    let migrate = Command::new("keytool")
        .args(["-importkeystore", "-srckeystore"])
        .arg(&jks_path)
        .args(["-srcstoretype", "JKS", "-srcstorepass", "rust-store-pw"])
        .args(["-srcalias", "rustkey", "-srckeypass", "rust-key-pw"])
        .arg("-destkeystore")
        .arg(&p12_path)
        .args(["-deststoretype", "PKCS12", "-deststorepass", "p12pass"])
        .output()
        .unwrap();
    assert!(
        migrate.status.success(),
        "keytool could not decrypt our key: {}{}",
        String::from_utf8_lossy(&migrate.stdout),
        String::from_utf8_lossy(&migrate.stderr),
    );

    std::fs::remove_dir_all(&dir).ok();
}
