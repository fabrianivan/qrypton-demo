//! Example 01: Zero-Trust Post-Quantum Secret Vault
//!
//! Demonstrates authenticated signcryption (`seal_authenticated` / `open_authenticated`)
//! combining X25519 + ML-KEM-1024 + Ed25519 + ML-DSA-87 + CMT-4 Key-Committing XChaCha20-Poly1305.

use qrypton::{
    EnvelopeHeader, QryptonRng, Result, harden_process, kem, open_authenticated,
    seal_authenticated, sig,
};
use qrypton_demo::hex_prefix;

fn main() -> Result<()> {
    let report = harden_process()?;
    println!("[hardening] core_dumps_disabled = {}", report.core_dumps_disabled);

    let mut rng = QryptonRng::new()?;
    let (vault_sk, vault_pk) = kem::generate_keypair(&mut rng)?;
    let (operator_sk, operator_vk) = sig::generate_keypair(&mut rng)?;

    println!("[keys] vault KEM pk fingerprint    = {}..", hex_prefix(&vault_pk.fingerprint(), 8));
    println!("[keys] operator SIG vk fingerprint = {}..", hex_prefix(operator_vk.fingerprint(), 8));
    println!("[keys] redacted secret key debug   = {vault_sk:?} / {operator_sk:?}");

    let secret_record = br#"{"db_password":"super-secret-prod-token","rotate_days":30}"#;
    let aad = b"vault=prod-ap-southeast-1;record=db-primary;schema=v1";

    let envelope = seal_authenticated(&operator_sk, &vault_pk, secret_record, aad, &mut rng)?;
    let (header, _, _) = EnvelopeHeader::split_frame(&envelope)?;

    println!(
        "[wire] magic=QRYP version=0x{:02x} suite=0x{:04x} ({:?}) total={} B (payload={} B, overhead={} B)",
        header.version,
        header.suite.id(),
        header.suite,
        envelope.len(),
        header.payload_len,
        envelope.len() - secret_record.len()
    );

    let decrypted = open_authenticated(&operator_vk, &vault_sk, &envelope, aad)?;
    assert_eq!(decrypted.as_slice(), secret_record);
    println!(
        "[open] verified Ed25519+ML-DSA-87 & decrypted {} bytes (debug={decrypted:?})",
        decrypted.len()
    );
    Ok(())
}
