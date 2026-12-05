//! Example 05: Offensive Red-Team Attack Simulation Suite (16 Live Attacks)
//!
//! Exercises 16 realistic cryptographic attacks against Qrypton and prints a live pass/fail
//! defense report showing the exact error returned for every attack vector.

use qrypton::aead::{self, MIN_CHUNK_SIZE, StreamDecryptor, StreamEncryptor};
use qrypton::kdf;
use qrypton::kem::{self, X25519_CT_LEN};
use qrypton::ratchet::{
    AuthenticatedHandshakeResponse, HandshakeInit, HandshakeResponse, QryptonSession,
};
use qrypton::sig::{self, ED25519_SIG_LEN, SIGNATURE_LEN};
use qrypton::types::{NONCE_LEN, QryptonAeadKey, QryptonCiphertext, QryptonNonce};
use qrypton::{
    QryptonError, QryptonKemCiphertext, QryptonPublicKey, QryptonRng, Result, open,
    open_authenticated, open_stream, seal_authenticated, seal_stream_authenticated,
};
use std::io::Cursor;

fn report(idx: usize, attack: &str, outcome: &str, blocked: bool) {
    assert!(blocked, "Attack #{idx} ({attack}) was NOT blocked!");
    println!("| {idx:>2} | {attack:<42} | {outcome:<28} | BLOCKED |");
}

fn main() -> Result<()> {
    let mut rng = QryptonRng::new()?;
    let (alice_sig_sk, alice_sig_vk) = sig::generate_keypair(&mut rng)?;
    let (bob_kem_sk, bob_kem_pk) = kem::generate_keypair(&mut rng)?;
    let (carol_kem_sk, _carol_kem_pk) = kem::generate_keypair(&mut rng)?;

    let msg = b"Top-secret wire transfer authorization #9942";
    let aad = b"org=code-alchemica;env=prod";
    let env = seal_authenticated(&alice_sig_sk, &bob_kem_pk, msg, aad, &mut rng)?;

    println!("|  # | Attack Vector                              | Qrypton Response             | Status  |");
    println!("|---:|--------------------------------------------|------------------------------|---------|");

    // 1. Version downgrade attack (0x01 -> 0x00)
    let mut v_down = env.clone();
    v_down[4] = 0x00;
    let e1 = open_authenticated(&alice_sig_vk, &bob_kem_sk, &v_down, aad).unwrap_err();
    report(1, "Protocol Version Downgrade (0x01->0x00)", &format!("{e1:?}"), e1 == QryptonError::UnsupportedVersion);

    // 2. Cipher Suite downgrade attack (0x0002 -> 0x0001)
    let mut s_down = env.clone();
    s_down[6] = 0x01;
    let e2 = open(&bob_kem_sk, &s_down, aad).unwrap_err();
    report(2, "Cipher Suite Downgrade (0x0002->0x0001)", &format!("{e2:?}"), e2 == QryptonError::AuthenticationFailed);

    // 3. 1-bit flip inside AEAD ciphertext body
    let mut ct_flip = env.clone();
    ct_flip[15 + 1600 + NONCE_LEN + 32 + 5] ^= 0x01;
    let e3 = open_authenticated(&alice_sig_vk, &bob_kem_sk, &ct_flip, aad).unwrap_err();
    report(3, "1-Bit Ciphertext Flip (Verify-then-Decrypt)", &format!("{e3:?}"), e3 == QryptonError::VerificationFailed);

    // 4. Forge Ed25519 half of hybrid signature only
    let sig_start = env.len() - SIGNATURE_LEN;
    let mut bad_ed = env.clone();
    bad_ed[sig_start + 3] ^= 0x01;
    let e4 = open_authenticated(&alice_sig_vk, &bob_kem_sk, &bad_ed, aad).unwrap_err();
    report(4, "Ed25519-Only Signature Tamper (Strict AND)", &format!("{e4:?}"), e4 == QryptonError::VerificationFailed);

    // 5. Forge ML-DSA-87 half of hybrid signature only (identical error — zero oracle)
    let mut bad_ml = env.clone();
    bad_ml[sig_start + ED25519_SIG_LEN + 200] ^= 0x01;
    let e5 = open_authenticated(&alice_sig_vk, &bob_kem_sk, &bad_ml, aad).unwrap_err();
    report(5, "ML-DSA-87-Only Signature Tamper (No Oracle)", &format!("{e5:?}"), e5 == e4 && e5 == QryptonError::VerificationFailed);

    // 6. IND-CCA2 Chosen-Ciphertext Oracle Probe on ML-KEM-1024
    let (kem_ct, ss_good) = kem::encapsulate(&bob_kem_pk, &mut rng)?;
    let mut kem_bad_bytes = kem_ct.to_bytes();
    kem_bad_bytes[X25519_CT_LEN + 99] ^= 0x80;
    let kem_bad = QryptonKemCiphertext::from_bytes(&kem_bad_bytes)?;
    let ss_rej1 = kem::decapsulate(&bob_kem_sk, &kem_bad)?;
    let ss_rej2 = kem::decapsulate(&bob_kem_sk, &kem_bad)?;
    let ind_cca2_ok = !bool::from(ss_good.ct_eq(&ss_rej1)) && bool::from(ss_rej1.ct_eq(&ss_rej2));
    report(6, "IND-CCA2 ML-KEM Oracle Probe", "Implicit Rejection (Det. PR)", ind_cca2_ok);

    // 7. Invisible Salamanders (Multi-Key AEAD Spliced Commit-Tag Attack)
    let k1 = QryptonAeadKey::generate(&mut rng)?;
    let k2 = QryptonAeadKey::generate(&mut rng)?;
    let fixed_n = [0x33u8; NONCE_LEN];
    let c1 = aead::encrypt(&k1, QryptonNonce::from_bytes(fixed_n), msg, aad)?;
    let c2 = aead::encrypt(&k2, QryptonNonce::from_bytes(fixed_n), msg, aad)?;
    let mut spliced = c1.to_bytes();
    spliced[NONCE_LEN..NONCE_LEN + 32].copy_from_slice(c2.commit_tag());
    let c_spliced = QryptonCiphertext::from_bytes(&spliced)?;
    let e7a = aead::decrypt(&k1, &c_spliced, aad).unwrap_err();
    let e7b = aead::decrypt(&k2, &c_spliced, aad).unwrap_err();
    report(7, "Invisible Salamanders (Multi-Key CMT-4)", &format!("{e7a:?}"), e7a == QryptonError::AuthenticationFailed && e7b == QryptonError::AuthenticationFailed);

    // 8. Surreptitious Forwarding (Alice->Bob envelope re-addressed to Carol)
    let e8 = open_authenticated(&alice_sig_vk, &carol_kem_sk, &env, aad).unwrap_err();
    report(8, "Surreptitious Forwarding (Bob -> Carol)", &format!("{e8:?}"), e8 == QryptonError::VerificationFailed);

    // 9. Curve25519 Small-Order Point Injection (u = 0)
    let mut weak_pk = bob_kem_pk.to_bytes();
    weak_pk[0..32].fill(0x00);
    let e9 = QryptonPublicKey::from_bytes(&weak_pk).unwrap_err();
    report(9, "Curve25519 Small-Order Point Injection", &format!("{e9:?}"), e9 == QryptonError::InvalidEncoding);

    // 10. Non-Canonical ML-KEM-1024 Polynomial Coefficient (>= 3329)
    let mut noncanon_pk = bob_kem_pk.to_bytes();
    noncanon_pk[32] = 0xFF;
    noncanon_pk[33] |= 0x0F;
    let e10 = QryptonPublicKey::from_bytes(&noncanon_pk).unwrap_err();
    report(10, "Non-Canonical ML-KEM Coeff (>= 3329)", &format!("{e10:?}"), e10 == QryptonError::InvalidEncoding);

    // 11. STREAM Chunk Reordering & Truncation Attack
    let (mut senc, shdr) = StreamEncryptor::new(&k1, aad, MIN_CHUNK_SIZE, &mut rng)?;
    let ch0 = senc.encrypt_next(&[0xAA; 1024])?;
    let ch1 = senc.encrypt_last(&[0xBB; 128])?;
    let mut sdec = StreamDecryptor::new(&k1, &shdr, aad)?;
    let e11 = sdec.decrypt_next(&ch1).unwrap_err();
    let mut sdec_trunc = StreamDecryptor::new(&k1, &shdr, aad)?;
    let _ = sdec_trunc.decrypt_next(&ch0)?;
    let e11_t = sdec_trunc.finish().unwrap_err();
    report(11, "STREAM Reordering + Truncation Attack", &format!("{e11:?} / {e11_t:?}"), e11 == QryptonError::AuthenticationFailed && e11_t == QryptonError::InvalidState);

    // 12. PQ Double Ratchet Replay & Forged Ratchet State Poisoning
    let (pending, init) = QryptonSession::initiate(&bob_kem_pk, aad, &mut rng)?;
    let (mut bob_s, resp) = QryptonSession::respond(&bob_kem_sk, &HandshakeInit::from_bytes(&init.to_bytes())?, aad, &mut rng)?;
    let mut alice_s = pending.finish(&HandshakeResponse::from_bytes(&resp.to_bytes())?)?;
    let m0 = alice_s.encrypt_message(b"tx-0", aad)?;
    let _ = bob_s.decrypt_message(&m0, aad)?;
    let e12 = bob_s.decrypt_message(&m0, aad).unwrap_err();
    report(12, "PQ Ratchet Replay + Atomic State Defense", &format!("{e12:?}"), e12 == QryptonError::AuthenticationFailed);

    // 13. Poisoned STREAM Decryptor finish() Bypass Attempt
    let e13 = sdec.finish().unwrap_err();
    report(13, "Poisoned STREAM finish() Bypass Attempt", &format!("{e13:?}"), e13 == QryptonError::AuthenticationFailed);

    // 14. Mutually Authenticated Ratchet UKS / Reflection Attack
    let (p_ref, i_ref) = QryptonSession::initiate_authenticated(&alice_sig_sk, &alice_sig_vk, &bob_kem_pk, aad, &mut rng)?;
    let e14 = p_ref.finish(&AuthenticatedHandshakeResponse::from_bytes(&i_ref.to_bytes())?).unwrap_err();
    report(14, "Mutual Ratchet Reflection / UKS Attack", &format!("{e14:?}"), e14 == QryptonError::VerificationFailed);

    // 15. Cross-Suite Confusion Attack (Suite 0x0005 -> Suite 0x0003 Opener)
    let mut auth_stream = Vec::new();
    seal_stream_authenticated(&alice_sig_sk, &bob_kem_pk, aad, MIN_CHUNK_SIZE, &mut rng, &mut Cursor::new(msg), &mut auth_stream)?;
    let e15 = open_stream(&bob_kem_sk, aad, &mut Cursor::new(&auth_stream), &mut Vec::new()).unwrap_err();
    report(15, "Cross-Suite Stream Confusion (0x05->0x03)", &format!("{e15:?}"), e15 == QryptonError::UnsupportedSuite);

    // 16. HKDF-SHA3-512 Overflow Output-Buffer Leakage Probe
    let mut over = vec![0xAAu8; 255 * 64 + 1];
    let e16 = kdf::hkdf_sha3_512(b"salt", b"ikm", b"info", &mut over).unwrap_err();
    let wiped = over.iter().all(|&b| b == 0);
    report(16, "HKDF-SHA3-512 Overflow + Buffer Wipe", &format!("{e16:?} (wiped={wiped})"), e16 == QryptonError::CryptoFailure && wiped);

    println!("\nSummary: 16/16 simulated attacks completely blocked.");
    Ok(())
}
