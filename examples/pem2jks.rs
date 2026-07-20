//! Build a JKS trust store from a PEM certificate bundle.
//!
//! ```sh
//! cargo run --example pem2jks -- ca-bundle.pem truststore.jks changeit
//! ```

use jkstore::JavaKeyStore;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [pem_path, out_path, password] = args.as_slice() else {
        eprintln!("usage: pem2jks <bundle.pem> <out.jks> <store-password>");
        std::process::exit(2);
    };

    let pem = std::fs::read_to_string(pem_path).expect("read PEM bundle");
    let mut ks = JavaKeyStore::new();
    let n = ks
        .add_trusted_certs_from_pem(&pem)
        .expect("parse PEM bundle");
    std::fs::write(out_path, ks.to_bytes(password).expect("serialize")).expect("write keystore");
    eprintln!("wrote {n} certificate(s) to {out_path}");
}
