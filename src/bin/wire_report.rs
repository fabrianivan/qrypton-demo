//! Prints exact wire sizes and framing overheads for every Qrypton v0.1.0 structure.

use qrypton::aead::{DEFAULT_CHUNK_SIZE, STREAM_HEADER_LEN};
use qrypton::kem::{KEM_CIPHERTEXT_LEN, PUBLIC_KEY_LEN, SECRET_SEED_LEN};
use qrypton::ratchet::{HANDSHAKE_INIT_LEN, HANDSHAKE_RESPONSE_LEN};
use qrypton::sig::{SIGNATURE_LEN, SIGNING_SEED_LEN, VERIFYING_KEY_LEN};
use qrypton::sig::root::{SlhDsa256fSigningKey, SlhDsa256sSigningKey};
use qrypton::types::{ENVELOPE_HEADER_LEN, MIN_CIPHERTEXT_LEN};
use qrypton::{QryptonRng, Result, kem, seal, seal_authenticated, seal_stream, sig};
use std::io::Cursor;

fn main() -> Result<()> {
    let mut rng = QryptonRng::new()?;
    let (_kem_sk, kem_pk) = kem::generate_keypair(&mut rng)?;
    let (sig_sk, _sig_vk) = sig::generate_keypair(&mut rng)?;

    let slh_f = SlhDsa256fSigningKey::generate(&mut rng)?;
    let slh_f_sig = slh_f.sign(b"fw", b"root", &mut rng)?;
    let slh_s = SlhDsa256sSigningKey::generate(&mut rng)?;
    let slh_s_sig = slh_s.sign(b"fw", b"root", &mut rng)?;

    println!("### Key & Primitive Wire Sizes\n");
    println!("| Artifact | Algorithms | Exact Size (bytes) |");
    println!("| :--- | :--- | ---: |");
    println!("| `QryptonPublicKey` | X25519 (32) + ML-KEM-1024 (1568) | {PUBLIC_KEY_LEN} |");
    println!("| `QryptonSecretKey` seed | X25519 (32) + ML-KEM-1024 (64) | {SECRET_SEED_LEN} |");
    println!("| `QryptonKemCiphertext` | X25519 eph (32) + ML-KEM-1024 (1568) | {KEM_CIPHERTEXT_LEN} |");
    println!("| `QryptonVerifyingKey` | Ed25519 (32) + ML-DSA-87 (2592) | {VERIFYING_KEY_LEN} |");
    println!("| `QryptonSigningKey` seed | Ed25519 (32) + ML-DSA-87 (32) | {SIGNING_SEED_LEN} |");
    println!("| `QryptonSignature` | Ed25519 (64) + ML-DSA-87 (4627) | {SIGNATURE_LEN} |");
    println!("| `SlhDsa256f` (vk / sig) | FIPS 205 SLH-DSA-SHAKE-256f | {} / {} |", slh_f.verifying_key().to_bytes().len(), slh_f_sig.to_bytes().len());
    println!("| `SlhDsa256s` (vk / sig) | FIPS 205 SLH-DSA-SHAKE-256s | {} / {} |", slh_s.verifying_key().to_bytes().len(), slh_s_sig.to_bytes().len());
    println!("| `EnvelopeHeader` | `QRYP` (4) + ver (1) + suite (2) + len (8) | {ENVELOPE_HEADER_LEN} |");
    println!("| `QryptonCiphertext` overhead | nonce (24) + CMT-4 tag (32) + Poly1305 (16) | {MIN_CIPHERTEXT_LEN} |");
    println!("| `StreamHeader` | `QRYP` + ver + suite + chunk + salt + rsvd | {STREAM_HEADER_LEN} |");
    println!("| `HandshakeInit` / `Response` | KEM CT (1600) + Ephemeral PK (1600) | {HANDSHAKE_INIT_LEN} / {HANDSHAKE_RESPONSE_LEN} |");

    println!("\n### Envelope Overhead Across Payload Sizes\n");
    println!("| Plaintext Size | Suite `0x0001` Anon | Suite `0x0002` Signcrypted | Suite `0x0003` STREAM (64 KiB chunks) |");
    println!("| ---: | ---: | ---: | ---: |");
    for sz in [0usize, 256, 4096, 65_536, 1_048_576] {
        let data = vec![0xAAu8; sz];
        let a = seal(&kem_pk, &data, b"aad", &mut rng)?;
        let s = seal_authenticated(&sig_sk, &kem_pk, &data, b"aad", &mut rng)?;
        let mut st = Vec::new();
        seal_stream(&kem_pk, b"aad", DEFAULT_CHUNK_SIZE, &mut rng, &mut Cursor::new(&data), &mut st)?;
        println!(
            "| {sz} B | {} B (+{} B) | {} B (+{} B) | {} B (+{} B) |",
            a.len(), a.len() - sz,
            s.len(), s.len() - sz,
            st.len(), st.len() - sz
        );
    }
    Ok(())
}
