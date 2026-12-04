//! Comprehensive Release Benchmark Suite for `code-alchemica/qrypton` v0.1.0.
//!
//! Run with: `cargo run --release --bin bench`

use qrypton::aead::{self, DEFAULT_CHUNK_SIZE, decrypt_stream, encrypt_stream};
use qrypton::kem::{self, X25519_CT_LEN};
use qrypton::ratchet::{HandshakeInit, HandshakeResponse, QryptonSession};
use qrypton::sig::{self, ED25519_SIG_LEN};
use qrypton::sig::root::{SlhDsa256fSigningKey, SlhDsa256sSigningKey};
use qrypton::types::{QryptonAeadKey, QryptonNonce};
use qrypton::{
    QryptonKemCiphertext, QryptonRng, QryptonSignature, Result, harden_process, open,
    open_authenticated, seal, seal_authenticated,
};
use qrypton_demo::{BenchStats, measure};
use std::io::Cursor;

fn print_table(title: &str, rows: &[BenchStats]) {
    println!("\n### {title}\n");
    println!("| Operation | Iters | p50 | p95 | Mean | Throughput |");
    println!("| :--- | ---: | ---: | ---: | ---: | ---: |");
    for r in rows {
        let fmt_time = |us: f64| -> String {
            if us >= 1_000.0 {
                format!("{:.2} ms", us / 1_000.0)
            } else {
                format!("{us:.1} us")
            }
        };
        let throughput = match r.mib_per_sec {
            Some(mib) => format!("{mib:.1} MiB/s ({:.0} ops/s)", r.ops_per_sec),
            None => format!("{:.0} ops/s", r.ops_per_sec),
        };
        println!(
            "| {} | {} | {} | {} | {} | {} |",
            r.name,
            r.iterations,
            fmt_time(r.p50_us),
            fmt_time(r.p95_us),
            fmt_time(r.mean_us),
            throughput
        );
    }
}

fn main() -> Result<()> {
    let _ = harden_process()?;
    let mut rng = QryptonRng::new()?;
    let aad = b"qrypton-benchmark-aad-v0.1.0";

    // -----------------------------------------------------------------------
    // 1. CSPRNG (Kernel + SP 800-90B Health Tests + SHAKE256)
    // -----------------------------------------------------------------------
    let mut buf32 = [0u8; 32];
    let mut buf4k = vec![0u8; 4096];
    let rng_rows = vec![
        measure("QryptonRng::new (1024 B SP 800-90B startup)", 5, 100, 0, || {
            let _ = QryptonRng::new()?;
            Ok(())
        })?,
        measure("QryptonRng::fill (32 B)", 50, 2_000, 32, || {
            rng.fill(&mut buf32)
        })?,
        measure("QryptonRng::fill (4 KiB)", 50, 1_000, 4096, || {
            rng.fill(&mut buf4k)
        })?,
    ];
    print_table("1. CSPRNG (Kernel + SP 800-90B RCT/APT + SHAKE256)", &rng_rows);

    // -----------------------------------------------------------------------
    // 2. Hybrid KEM (X25519 + ML-KEM-1024 + HKDF-SHA3-512)
    // -----------------------------------------------------------------------
    let (kem_sk, kem_pk) = kem::generate_keypair(&mut rng)?;
    let (kem_ct, _) = kem::encapsulate(&kem_pk, &mut rng)?;
    let mut bad_kem_bytes = kem_ct.to_bytes();
    bad_kem_bytes[X25519_CT_LEN + 33] ^= 0x01;
    let kem_ct_bad = QryptonKemCiphertext::from_bytes(&bad_kem_bytes)?;

    let kem_rows = vec![
        measure("Hybrid KEM KeyGen (X25519 + ML-KEM-1024)", 20, 500, 0, || {
            let _ = kem::generate_keypair(&mut rng)?;
            Ok(())
        })?,
        measure("Hybrid KEM Encapsulate", 20, 500, 0, || {
            let _ = kem::encapsulate(&kem_pk, &mut rng)?;
            Ok(())
        })?,
        measure("Hybrid KEM Decapsulate (valid)", 20, 500, 0, || {
            let _ = kem::decapsulate(&kem_sk, &kem_ct)?;
            Ok(())
        })?,
        measure("Hybrid KEM Decapsulate (IND-CCA2 implicit reject)", 20, 500, 0, || {
            let _ = kem::decapsulate(&kem_sk, &kem_ct_bad)?;
            Ok(())
        })?,
    ];
    print_table("2. Hybrid KEM (X25519 + ML-KEM-1024, FIPS 203)", &kem_rows);

    // -----------------------------------------------------------------------
    // 3. Hybrid Signatures (Ed25519 + ML-DSA-87) + Root of Trust (SLH-DSA)
    // -----------------------------------------------------------------------
    let (sig_sk, sig_vk) = sig::generate_keypair(&mut rng)?;
    let msg_1k = vec![0x42u8; 1024];
    let valid_sig = sig::sign(&sig_sk, &msg_1k, b"bench", &mut rng)?;

    let mut bad_ed_bytes = valid_sig.to_bytes();
    bad_ed_bytes[7] ^= 0x01;
    let bad_ed_sig = QryptonSignature::from_bytes(&bad_ed_bytes)?;

    let mut bad_ml_bytes = valid_sig.to_bytes();
    bad_ml_bytes[ED25519_SIG_LEN + 100] ^= 0x01;
    let bad_ml_sig = QryptonSignature::from_bytes(&bad_ml_bytes)?;

    let slh_f_sk = SlhDsa256fSigningKey::generate(&mut rng)?;
    let slh_f_sig = slh_f_sk.sign(&msg_1k, b"root", &mut rng)?;
    let slh_s_sk = SlhDsa256sSigningKey::generate(&mut rng)?;
    let slh_s_sig = slh_s_sk.sign(&msg_1k, b"root", &mut rng)?;

    let sig_rows = vec![
        measure("Hybrid Sig KeyGen (Ed25519 + ML-DSA-87)", 10, 300, 0, || {
            let _ = sig::generate_keypair(&mut rng)?;
            Ok(())
        })?,
        measure("Hybrid Sig Sign (hedged, 1 KiB msg)", 10, 300, 0, || {
            let _ = sig::sign(&sig_sk, &msg_1k, b"bench", &mut rng)?;
            Ok(())
        })?,
        measure("Hybrid Sig Sign (deterministic, 1 KiB msg)", 10, 300, 0, || {
            let _ = sig_sk.sign_deterministic(&msg_1k, b"bench")?;
            Ok(())
        })?,
        measure("Hybrid Sig Verify (valid, strict AND)", 10, 300, 0, || {
            sig::verify(&sig_vk, &msg_1k, b"bench", &valid_sig)
        })?,
        measure("Hybrid Sig Verify (bad Ed25519, non-short-circuit)", 10, 300, 0, || {
            let _ = sig::verify(&sig_vk, &msg_1k, b"bench", &bad_ed_sig);
            Ok(())
        })?,
        measure("Hybrid Sig Verify (bad ML-DSA-87, non-short-circuit)", 10, 300, 0, || {
            let _ = sig::verify(&sig_vk, &msg_1k, b"bench", &bad_ml_sig);
            Ok(())
        })?,
        measure("SLH-DSA-SHAKE-256f KeyGen (FIPS 205)", 2, 20, 0, || {
            let _ = SlhDsa256fSigningKey::generate(&mut rng)?;
            Ok(())
        })?,
        measure("SLH-DSA-SHAKE-256f Sign (FIPS 205)", 1, 10, 0, || {
            let _ = slh_f_sk.sign(&msg_1k, b"root", &mut rng)?;
            Ok(())
        })?,
        measure("SLH-DSA-SHAKE-256f Verify (FIPS 205)", 2, 50, 0, || {
            slh_f_sk.verifying_key().verify(&msg_1k, b"root", &slh_f_sig)
        })?,
        measure("SLH-DSA-SHAKE-256s Sign (FIPS 205, compact)", 1, 3, 0, || {
            let _ = slh_s_sk.sign(&msg_1k, b"root", &mut rng)?;
            Ok(())
        })?,
        measure("SLH-DSA-SHAKE-256s Verify (FIPS 205, compact)", 2, 50, 0, || {
            slh_s_sk.verifying_key().verify(&msg_1k, b"root", &slh_s_sig)
        })?,
    ];
    print_table("3. Hybrid Signatures (Ed25519 + ML-DSA-87) & SLH-DSA Root of Trust", &sig_rows);

    // -----------------------------------------------------------------------
    // 4. Key-Committing AEAD (CMT-4 XChaCha20-Poly1305) & 16 MiB STREAM
    // -----------------------------------------------------------------------
    let aead_key = QryptonAeadKey::generate(&mut rng)?;
    let p64 = vec![0x11u8; 64];
    let p1k = vec![0x22u8; 1024];
    let p64k = vec![0x33u8; 64 * 1024];
    let p1m = vec![0x44u8; 1024 * 1024];
    let p16m = vec![0x55u8; 16 * 1024 * 1024];

    let c64 = aead::encrypt(&aead_key, QryptonNonce::generate(&mut rng)?, &p64, aad)?;
    let c1k = aead::encrypt(&aead_key, QryptonNonce::generate(&mut rng)?, &p1k, aad)?;
    let c64k = aead::encrypt(&aead_key, QryptonNonce::generate(&mut rng)?, &p64k, aad)?;
    let c1m = aead::encrypt(&aead_key, QryptonNonce::generate(&mut rng)?, &p1m, aad)?;

    let mut stream_16m_enc = Vec::with_capacity(p16m.len() + 65_536);
    encrypt_stream(
        &aead_key,
        aad,
        DEFAULT_CHUNK_SIZE,
        &mut rng,
        &mut Cursor::new(&p16m),
        &mut stream_16m_enc,
    )?;

    let aead_rows = vec![
        measure("CMT-4 AEAD Encrypt (64 B)", 50, 2_000, 64, || {
            let n = QryptonNonce::generate(&mut rng)?;
            let _ = aead::encrypt(&aead_key, n, &p64, aad)?;
            Ok(())
        })?,
        measure("CMT-4 AEAD Decrypt (64 B)", 50, 2_000, 64, || {
            let _ = aead::decrypt(&aead_key, &c64, aad)?;
            Ok(())
        })?,
        measure("CMT-4 AEAD Encrypt (1 KiB)", 50, 1_000, 1024, || {
            let n = QryptonNonce::generate(&mut rng)?;
            let _ = aead::encrypt(&aead_key, n, &p1k, aad)?;
            Ok(())
        })?,
        measure("CMT-4 AEAD Decrypt (1 KiB)", 50, 1_000, 1024, || {
            let _ = aead::decrypt(&aead_key, &c1k, aad)?;
            Ok(())
        })?,
        measure("CMT-4 AEAD Encrypt (64 KiB)", 20, 500, 65_536, || {
            let n = QryptonNonce::generate(&mut rng)?;
            let _ = aead::encrypt(&aead_key, n, &p64k, aad)?;
            Ok(())
        })?,
        measure("CMT-4 AEAD Decrypt (64 KiB)", 20, 500, 65_536, || {
            let _ = aead::decrypt(&aead_key, &c64k, aad)?;
            Ok(())
        })?,
        measure("CMT-4 AEAD Encrypt (1 MiB)", 5, 100, 1024 * 1024, || {
            let n = QryptonNonce::generate(&mut rng)?;
            let _ = aead::encrypt(&aead_key, n, &p1m, aad)?;
            Ok(())
        })?,
        measure("CMT-4 AEAD Decrypt (1 MiB)", 5, 100, 1024 * 1024, || {
            let _ = aead::decrypt(&aead_key, &c1m, aad)?;
            Ok(())
        })?,
        measure("STREAM Encrypt (16 MiB, 64 KiB chunks)", 1, 10, p16m.len(), || {
            let mut out = Vec::with_capacity(p16m.len() + 65_536);
            let _ = encrypt_stream(
                &aead_key,
                aad,
                DEFAULT_CHUNK_SIZE,
                &mut rng,
                &mut Cursor::new(&p16m),
                &mut out,
            )?;
            Ok(())
        })?,
        measure("STREAM Decrypt (16 MiB, 64 KiB chunks)", 1, 10, p16m.len(), || {
            let mut out = Vec::with_capacity(p16m.len());
            let _ = decrypt_stream(
                &aead_key,
                aad,
                &mut Cursor::new(&stream_16m_enc),
                &mut out,
            )?;
            Ok(())
        })?,
    ];
    print_table("4. Key-Committing AEAD (CMT-4 XChaCha20-Poly1305) & STREAM", &aead_rows);

    // -----------------------------------------------------------------------
    // 5. High-Level Envelopes & PQ Double Ratchet Session
    // -----------------------------------------------------------------------
    let anon_1k = seal(&kem_pk, &p1k, aad, &mut rng)?;
    let auth_1k = seal_authenticated(&sig_sk, &kem_pk, &p1k, aad, &mut rng)?;
    let auth_64k = seal_authenticated(&sig_sk, &kem_pk, &p64k, aad, &mut rng)?;

    let (pending, hs_init) = QryptonSession::initiate(&kem_pk, b"bench-sess", &mut rng)?;
    let (mut bob, hs_resp) = QryptonSession::respond(
        &kem_sk,
        &HandshakeInit::from_bytes(&hs_init.to_bytes())?,
        b"bench-sess",
        &mut rng,
    )?;
    let mut alice = pending.finish(&HandshakeResponse::from_bytes(&hs_resp.to_bytes())?)?;

    let proto_rows = vec![
        measure("Envelope Seal (Suite 0x0001 Anon, 1 KiB)", 10, 300, 1024, || {
            let _ = seal(&kem_pk, &p1k, aad, &mut rng)?;
            Ok(())
        })?,
        measure("Envelope Open (Suite 0x0001 Anon, 1 KiB)", 10, 300, 1024, || {
            let _ = open(&kem_sk, &anon_1k, aad)?;
            Ok(())
        })?,
        measure("Envelope SealAuthenticated (Suite 0x0002, 1 KiB)", 10, 200, 1024, || {
            let _ = seal_authenticated(&sig_sk, &kem_pk, &p1k, aad, &mut rng)?;
            Ok(())
        })?,
        measure("Envelope OpenAuthenticated (Suite 0x0002, 1 KiB)", 10, 200, 1024, || {
            let _ = open_authenticated(&sig_vk, &kem_sk, &auth_1k, aad)?;
            Ok(())
        })?,
        measure("Envelope OpenAuthenticated (Suite 0x0002, 64 KiB)", 10, 200, 65_536, || {
            let _ = open_authenticated(&sig_vk, &kem_sk, &auth_64k, aad)?;
            Ok(())
        })?,
        measure("PQ Ratchet Full Handshake (init+respond+finish)", 5, 100, 0, || {
            let (p, hi) = QryptonSession::initiate(&kem_pk, b"hs", &mut rng)?;
            let (_b, hr) = QryptonSession::respond(&kem_sk, &hi, b"hs", &mut rng)?;
            let _a = p.finish(&hr)?;
            Ok(())
        })?,
        measure("PQ Ratchet Symmetric Message (enc+dec, 1 KiB)", 20, 500, 1024, || {
            let w = alice.encrypt_message(&p1k, aad)?;
            let _ = bob.decrypt_message(&w, aad)?;
            Ok(())
        })?,
        measure("PQ Ratchet Full KEM Ratchet (send+dec, 1 KiB)", 10, 200, 1024, || {
            let w = alice.ratchet_send(&p1k, aad, &mut rng)?;
            let _ = bob.decrypt_message(&w, aad)?;
            Ok(())
        })?,
    ];
    print_table("5. High-Level Qrypton Envelopes & PQ Double Ratchet", &proto_rows);
    Ok(())
}
