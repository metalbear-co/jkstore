//! Convert a JKS keystore/truststore to a PEM bundle on stdout.
//!
//! ```sh
//! cargo run --example jks2pem -- truststore.jks [store-password [key-password]]
//! ```
//!
//! Without a store password the integrity digest is not checked. With a
//! key password, private keys are decrypted and included as PKCS#8 PEM.

use jkstore::JavaKeyStore;

fn main() {
    let mut args = std::env::args().skip(1);
    let path = args.next().unwrap_or_else(|| {
        eprintln!("usage: jks2pem <keystore.jks> [store-password [key-password]]");
        std::process::exit(2);
    });
    let store_password = args.next();
    let key_password = args.next();

    let data = std::fs::read(&path).expect("read keystore file");
    let ks = match &store_password {
        Some(pw) => JavaKeyStore::parse_verified(&data, pw).expect("parse keystore"),
        None => JavaKeyStore::parse(&data).expect("parse keystore"),
    };

    let pem = match &key_password {
        Some(pw) => ks.to_pem_with_keys(pw).expect("decrypt private keys"),
        None => ks.to_pem(),
    };
    print!("{pem}");
}
