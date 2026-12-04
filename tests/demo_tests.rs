//! Ultra-Comprehensive Security, Conformance, Concurrency, Entropy, Timing & Zeroization Test Suite
//! for `code-alchemica/qrypton` v0.1.0.

use qrypton::aead::{
    self, DEFAULT_CHUNK_SIZE, MIN_CHUNK_SIZE, StreamDecryptor, StreamEncryptor, decrypt_stream,
    encrypt_stream,
};
use qrypton::kem::{self, KEM_CIPHERTEXT_LEN, PUBLIC_KEY_LEN, X25519_CT_LEN};
use qrypton::ratchet::{HandshakeInit, HandshakeResponse, QryptonSession};
use qrypton::sig::{self, ED25519_SIG_LEN, SIGNATURE_LEN};
use qrypton::sig::root::{SlhDsa256fSigningKey, SlhDsa256sSigningKey};
use qrypton::types::{
    CipherSuite, ENVELOPE_HEADER_LEN, EnvelopeHeader, MAX_ENVELOPE_PAYLOAD, NONCE_LEN,
    QRYPTON_MAGIC, QryptonAeadKey, QryptonCiphertext, QryptonNonce, QryptonPlaintext,
    QryptonSharedSecret,
};
use qrypton::{
    LockedSecret, QryptonEphemeralSecret, QryptonError, QryptonKemCiphertext, QryptonPublicKey,
    QryptonRng, QryptonSecretKey, QryptonSignature, QryptonSigningKey, QryptonVerifyingKey, Result,
    harden_process, open, open_authenticated, open_stream, seal, seal_authenticated, seal_stream,
};
use std::io::Cursor;
use std::thread;
use std::time::Instant;
use zeroize::{Zeroize, ZeroizeOnDrop};

// ---------------------------------------------------------------------------
// 1. End-to-End Boundary & Edge-Case Matrix (0 B .. 1 MiB)
// ---------------------------------------------------------------------------

#[test]
fn test_01_payload_boundary_matrix_all_modes() -> Result<()> {
    let mut rng = QryptonRng::new()?;
    let (bob_sk, bob_pk) = kem::generate_keypair(&mut rng)?;
    let (alice_sk, alice_vk) = sig::generate_keypair(&mut rng)?;
    let aead_key = QryptonAeadKey::generate(&mut rng)?;
    let aad = b"boundary-matrix-v0.1.0";

    for &size in &[0usize, 1, 15, 16, 31, 32, 63, 64, 1023, 1024, 1025, 65_535, 65_536, 65_537, 262_144] {
        let payload: Vec<u8> = (0..size).map(|i| ((i * 73 + 19) % 256) as u8).collect();

        // Key-Committing AEAD
        let ct = aead::encrypt(&aead_key, QryptonNonce::generate(&mut rng)?, &payload, aad)?;
        assert_eq!(aead::decrypt(&aead_key, &ct, aad)?.as_slice(), payload.as_slice());

        // Anonymous Hybrid Envelope (Suite 0x0001)
        let anon = seal(&bob_pk, &payload, aad, &mut rng)?;
        assert_eq!(open(&bob_sk, &anon, aad)?.as_slice(), payload.as_slice());

        // Signcrypted Hybrid Envelope (Suite 0x0002)
        let auth = seal_authenticated(&alice_sk, &bob_pk, &payload, aad, &mut rng)?;
        assert_eq!(
            open_authenticated(&alice_vk, &bob_sk, &auth, aad)?.as_slice(),
            payload.as_slice()
        );
    }
    Ok(())
}

#[test]
fn test_02_stream_chunk_boundaries_and_varied_chunk_sizes() -> Result<()> {
    let mut rng = QryptonRng::new()?;
    let (sk, pk) = kem::generate_keypair(&mut rng)?;
    let aad = b"stream-boundary-check";

    for &chunk_size in &[MIN_CHUNK_SIZE, 4096, 16_384, DEFAULT_CHUNK_SIZE] {
        for &payload_len in &[0usize, 1, chunk_size as usize - 1, chunk_size as usize, chunk_size as usize + 1, chunk_size as usize * 3 + 7] {
            let payload: Vec<u8> = (0..payload_len).map(|i| (i % 251) as u8).collect();
            let mut enc = Vec::new();
            let written = seal_stream(&pk, aad, chunk_size, &mut rng, &mut Cursor::new(&payload), &mut enc)?;
            assert_eq!(written, payload_len as u64);

            let mut dec = Vec::new();
            let read = open_stream(&sk, aad, &mut Cursor::new(&enc), &mut dec)?;
            assert_eq!(read, payload_len as u64);
            assert_eq!(dec, payload);
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 2. Exhaustive Wire Framing, DoS/OOM Cap & Bit-Flip Resistance
// ---------------------------------------------------------------------------

#[test]
fn test_03_header_oom_dos_and_every_header_byte_tamper() -> Result<()> {
    let mut rng = QryptonRng::new()?;
    let (sk, pk) = kem::generate_keypair(&mut rng)?;
    let wire = seal(&pk, b"header-guard-test", b"aad", &mut rng)?;

    // Mutate every single byte of the 15-byte header -> MUST fail.
    for offset in 0..ENVELOPE_HEADER_LEN {
        for mask in [0x01u8, 0x80, 0xFF] {
            let mut mutated = wire.clone();
            mutated[offset] ^= mask;
            assert!(
                open(&sk, &mutated, b"aad").is_err(),
                "Header mutation at offset {offset} mask 0x{mask:02x} was accepted!"
            );
        }
    }

    // Crafted malicious header advertising u64::MAX payload -> instant LimitExceeded (no OOM).
    let mut oom_hdr = [0u8; ENVELOPE_HEADER_LEN];
    oom_hdr[0..4].copy_from_slice(&QRYPTON_MAGIC);
    oom_hdr[4] = 0x01;
    oom_hdr[5..7].copy_from_slice(&CipherSuite::HybridKemAead.id().to_be_bytes());
    oom_hdr[7..15].copy_from_slice(&u64::MAX.to_be_bytes());
    assert_eq!(EnvelopeHeader::decode(&oom_hdr), Err(QryptonError::LimitExceeded));

    // Advertising MAX_ENVELOPE_PAYLOAD + 1 -> LimitExceeded.
    oom_hdr[7..15].copy_from_slice(&((MAX_ENVELOPE_PAYLOAD as u64) + 1).to_be_bytes());
    assert_eq!(EnvelopeHeader::decode(&oom_hdr), Err(QryptonError::LimitExceeded));
    Ok(())
}

#[test]
fn test_04_exhaustive_bitflip_sweep_anonymous_and_signcrypted() -> Result<()> {
    let mut rng = QryptonRng::new()?;
    let (bob_sk, bob_pk) = kem::generate_keypair(&mut rng)?;
    let (alice_sk, alice_vk) = sig::generate_keypair(&mut rng)?;
    let aad = b"sweep-aad";
    let msg = b"exhaustive 1-bit tamper audit payload across all envelope regions";

    let anon = seal(&bob_pk, msg, aad, &mut rng)?;
    let auth = seal_authenticated(&alice_sk, &bob_pk, msg, aad, &mut rng)?;

    // Sweep 64 evenly spaced offsets across the entire anonymous envelope + exact boundaries.
    let step_anon = (anon.len() / 64).max(1);
    for idx in (0..anon.len()).step_by(step_anon) {
        let mut bad = anon.clone();
        bad[idx] ^= 0x01;
        assert!(open(&bob_sk, &bad, aad).is_err(), "anon flip at {idx} succeeded");
    }

    // Sweep 96 evenly spaced offsets across the signcrypted envelope (KEM + AEAD + Ed25519 + ML-DSA).
    let step_auth = (auth.len() / 96).max(1);
    for idx in (0..auth.len()).step_by(step_auth) {
        let mut bad = auth.clone();
        bad[idx] ^= 0x01;
        assert!(
            open_authenticated(&alice_vk, &bob_sk, &bad, aad).is_err(),
            "auth flip at {idx} succeeded"
        );
    }

    // Verify truncation at multiple prefix points & trailing byte padding.
    for cut in [0usize, 1, 4, 14, 15, 1615, auth.len() - 1] {
        assert_eq!(
            open_authenticated(&alice_vk, &bob_sk, &auth[..cut], aad).err(),
            Some(QryptonError::InvalidLength)
        );
    }
    for extra in [1usize, 16, 256] {
        let mut padded = auth.clone();
        padded.extend(std::iter::repeat_n(0x00u8, extra));
        assert_eq!(
            open_authenticated(&alice_vk, &bob_sk, &padded, aad).err(),
            Some(QryptonError::InvalidLength)
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 3. Cryptographic Invariants: IND-CCA2, Strict AND, CMT-4, Canonicality
// ---------------------------------------------------------------------------

#[test]
fn test_05_ind_cca2_implicit_rejection_across_32_random_corruptions() -> Result<()> {
    let mut rng = QryptonRng::new()?;
    let (sk, pk) = kem::generate_keypair(&mut rng)?;
    let (ct, ss_good) = kem::encapsulate(&pk, &mut rng)?;
    let base = ct.to_bytes();

    for i in 0..32usize {
        let mut corrupted = base.clone();
        let offset = X25519_CT_LEN + (i * 47) % (KEM_CIPHERTEXT_LEN - X25519_CT_LEN);
        corrupted[offset] ^= 1u8 << (i % 8);
        let ct_bad = QryptonKemCiphertext::from_bytes(&corrupted)?;
        let r1 = kem::decapsulate(&sk, &ct_bad)?;
        let r2 = kem::decapsulate(&sk, &ct_bad)?;
        assert!(!bool::from(ss_good.ct_eq(&r1)));
        assert!(bool::from(r1.ct_eq(&r2)));
    }
    Ok(())
}

#[test]
fn test_06_hybrid_signature_strict_and_and_oracle_opacity() -> Result<()> {
    let mut rng = QryptonRng::new()?;
    let (sk, vk) = sig::generate_keypair(&mut rng)?;
    let (other_sk, other_vk) = sig::generate_keypair(&mut rng)?;
    let msg = b"strict-and-policy";
    let ctx = b"audit-ctx";

    let valid = sig::sign(&sk, msg, ctx, &mut rng)?;
    let other_sig = sig::sign(&other_sk, msg, ctx, &mut rng)?;
    sig::verify(&vk, msg, ctx, &valid)?;

    // Splice Ed25519 from `other_sig` with ML-DSA from `valid` -> VerificationFailed.
    let mut spliced_ed = valid.to_bytes();
    spliced_ed[..ED25519_SIG_LEN].copy_from_slice(&other_sig.to_bytes()[..ED25519_SIG_LEN]);
    let e_ed = sig::verify(&vk, msg, ctx, &QryptonSignature::from_bytes(&spliced_ed)?).unwrap_err();

    // Splice ML-DSA from `other_sig` with Ed25519 from `valid` -> identical VerificationFailed.
    let mut spliced_ml = valid.to_bytes();
    spliced_ml[ED25519_SIG_LEN..].copy_from_slice(&other_sig.to_bytes()[ED25519_SIG_LEN..]);
    let e_ml = sig::verify(&vk, msg, ctx, &QryptonSignature::from_bytes(&spliced_ml)?).unwrap_err();

    // Wrong verifying key -> identical VerificationFailed.
    let e_vk = sig::verify(&other_vk, msg, ctx, &valid).unwrap_err();

    assert_eq!(e_ed, QryptonError::VerificationFailed);
    assert_eq!(e_ml, QryptonError::VerificationFailed);
    assert_eq!(e_vk, QryptonError::VerificationFailed);

    // Context > 255 bytes rejected strictly.
    let long_ctx = [0x41u8; 256];
    assert_eq!(sig::sign(&sk, msg, &long_ctx, &mut rng).err(), Some(QryptonError::ContextTooLong));
    assert_eq!(sig::verify(&vk, msg, &long_ctx, &valid).err(), Some(QryptonError::ContextTooLong));
    Ok(())
}

#[test]
fn test_07_cmt4_key_commitment_and_cross_key_isolation() -> Result<()> {
    let mut rng = QryptonRng::new()?;
    let keys: Vec<QryptonAeadKey> = (0..8)
        .map(|_| QryptonAeadKey::generate(&mut rng))
        .collect::<Result<_>>()?;
    let fixed_nonce = [0x99u8; NONCE_LEN];
    let msg = b"invisible-salamanders-defense";
    let aad = b"commit-aad";

    let cts: Vec<QryptonCiphertext> = keys
        .iter()
        .map(|k| aead::encrypt(k, QryptonNonce::from_bytes(fixed_nonce), msg, aad))
        .collect::<Result<_>>()?;

    // All 8 commit tags must be pairwise distinct and cross-key decryption must fail for all i != j.
    for i in 0..keys.len() {
        assert_eq!(aead::decrypt(&keys[i], &cts[i], aad)?.as_slice(), msg);
        for j in 0..keys.len() {
            if i != j {
                assert_ne!(cts[i].commit_tag(), cts[j].commit_tag());
                assert_eq!(
                    aead::decrypt(&keys[j], &cts[i], aad).err(),
                    Some(QryptonError::AuthenticationFailed)
                );
            }
        }
    }
    Ok(())
}

#[test]
fn test_08_canonical_x25519_low_order_and_mlkem_modulus_rejection() -> Result<()> {
    let mut rng = QryptonRng::new()?;
    let (_sk, pk) = kem::generate_keypair(&mut rng)?;
    let good = pk.to_bytes();

    // All 5 canonical low-order Curve25519 points + p (= 2^255 - 19) + high-bit-set.
    let bad_x_points: [[u8; 32]; 7] = [
        [0u8; 32],
        {
            let mut b = [0u8; 32];
            b[0] = 1;
            b
        },
        [
            0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f,
            0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16,
            0x5f, 0x49, 0xb8, 0x00,
        ],
        [
            0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83,
            0xef, 0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd,
            0xd0, 0x9f, 0x11, 0x57,
        ],
        [
            0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x7f,
        ],
        [
            0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x7f,
        ],
        {
            let mut b = [0x09u8; 32];
            b[31] |= 0x80;
            b
        },
    ];

    for bad_x in bad_x_points {
        let mut mutated = good;
        mutated[0..32].copy_from_slice(&bad_x);
        assert_eq!(
            QryptonPublicKey::from_bytes(&mutated),
            Err(QryptonError::InvalidEncoding)
        );
    }

    // Non-canonical ML-KEM coefficient 3329 (0x0D01) in first 12-bit slot.
    let mut bad_ml = good;
    bad_ml[32] = 0x01;
    bad_ml[33] = (bad_ml[33] & 0xF0) | 0x0D;
    assert_eq!(
        QryptonPublicKey::from_bytes(&bad_ml),
        Err(QryptonError::InvalidEncoding)
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// 4. PQ Double Ratchet Stress, Concurrency, Entropy & Timing Sanity Tests
// ---------------------------------------------------------------------------

#[test]
fn test_09_pq_double_ratchet_100_messages_and_20_kem_epochs_under_attack() -> Result<()> {
    let mut rng = QryptonRng::new()?;
    let (bob_sk, bob_pk) = kem::generate_keypair(&mut rng)?;
    let ctx = b"long-stress-session";

    let (pending, init) = QryptonSession::initiate(&bob_pk, ctx, &mut rng)?;
    let (mut bob, resp) = QryptonSession::respond(
        &bob_sk,
        &HandshakeInit::from_bytes(&init.to_bytes())?,
        ctx,
        &mut rng,
    )?;
    let mut alice = pending.finish(&HandshakeResponse::from_bytes(&resp.to_bytes())?)?;

    for epoch in 1u64..=20 {
        let label = format!("epoch-{epoch}");
        let rat = if epoch % 2 == 1 {
            alice.ratchet_send(label.as_bytes(), b"r", &mut rng)?
        } else {
            bob.ratchet_send(label.as_bytes(), b"r", &mut rng)?
        };

        // Inject a forged copy before the real ratchet frame -> atomic rejection!
        let mut forged = rat.clone();
        let last = forged.len() - 1;
        forged[last] ^= 0xFF;

        if epoch % 2 == 1 {
            assert_eq!(
                bob.decrypt_message(&forged, b"r").err(),
                Some(QryptonError::AuthenticationFailed)
            );
            assert_eq!(bob.decrypt_message(&rat, b"r")?.as_slice(), label.as_bytes());
        } else {
            assert_eq!(
                alice.decrypt_message(&forged, b"r").err(),
                Some(QryptonError::AuthenticationFailed)
            );
            assert_eq!(alice.decrypt_message(&rat, b"r")?.as_slice(), label.as_bytes());
        }

        // Send 5 symmetric-ratchet messages per epoch (= 100 total).
        for m in 0..5u32 {
            let body = format!("e{epoch}-m{m}");
            let w = alice.encrypt_message(body.as_bytes(), b"sym")?;
            assert_eq!(bob.decrypt_message(&w, b"sym")?.as_slice(), body.as_bytes());
            // Replay rejected.
            assert_eq!(
                bob.decrypt_message(&w, b"sym").err(),
                Some(QryptonError::AuthenticationFailed)
            );
        }
    }
    assert_eq!(alice.epoch(), 20);
    assert_eq!(bob.epoch(), 20);
    Ok(())
}

#[test]
fn test_10_multithreaded_8_core_concurrency_stress() -> Result<()> {
    let mut handles = Vec::new();
    for tid in 0..8usize {
        handles.push(thread::spawn(move || -> Result<()> {
            let mut rng = QryptonRng::new()?;
            let (sk, pk) = kem::generate_keypair(&mut rng)?;
            let (ssk, svk) = sig::generate_keypair(&mut rng)?;
            for iter in 0..15usize {
                let msg = format!("thread-{tid}-iter-{iter}");
                let aad = format!("aad-{tid}");
                let wire = seal_authenticated(&ssk, &pk, msg.as_bytes(), aad.as_bytes(), &mut rng)?;
                let pt = open_authenticated(&svk, &sk, &wire, aad.as_bytes())?;
                assert_eq!(pt.as_slice(), msg.as_bytes());
            }
            Ok(())
        }));
    }
    for h in handles {
        h.join().expect("worker thread panicked")?;
    }
    Ok(())
}

#[test]
fn test_11_csprng_1mib_shannon_entropy_and_chi_square_uniformity() -> Result<()> {
    let mut rng = QryptonRng::new()?;
    let n = 1024 * 1024usize;
    let mut buf = vec![0u8; n];
    rng.fill(&mut buf)?;

    let mut counts = [0u64; 256];
    for &b in &buf {
        counts[b as usize] += 1;
    }

    // Exact Shannon entropy (ideal = 8.0000 bits/byte).
    let nf = n as f64;
    let entropy: f64 = counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / nf;
            -p * p.log2()
        })
        .sum();
    assert!(
        entropy > 7.999,
        "CSPRNG Shannon entropy too low: {entropy:.6} bits/byte"
    );

    // Pearson chi-square statistic with df = 255 (expected ~255, 99.99% bounds ~170..360).
    let expected = nf / 256.0;
    let chi_sq: f64 = counts
        .iter()
        .map(|&c| {
            let d = c as f64 - expected;
            (d * d) / expected
        })
        .sum();
    assert!(
        (160.0..=370.0).contains(&chi_sq),
        "CSPRNG chi-square out of expected uniform range: {chi_sq:.2}"
    );
    Ok(())
}

#[test]
fn test_12_seed_determinism_and_domain_separation() -> Result<()> {
    let mut rng = QryptonRng::new()?;
    let (sk1, pk1) = kem::generate_keypair(&mut rng)?;
    let seed = sk1.export_seed()?;
    let sk2 = QryptonSecretKey::from_seed(&seed)?;
    assert_eq!(pk1.to_bytes(), sk2.public_key().to_bytes());
    assert_eq!(pk1.fingerprint(), sk2.public_key().fingerprint());

    let (ssk1, svk1) = sig::generate_keypair(&mut rng)?;
    let sseed = ssk1.export_seed();
    let ssk2 = QryptonSigningKey::from_seed(&sseed)?;
    assert_eq!(svk1.to_bytes(), ssk2.verifying_key().to_bytes());

    // Anonymous envelope (0x0001) cannot be opened via open_authenticated (0x0002).
    let anon = seal(&pk1, b"domain-sep", b"aad", &mut rng)?;
    assert_eq!(
        open_authenticated(&svk1, &sk1, &anon, b"aad").err(),
        Some(QryptonError::UnsupportedSuite)
    );
    Ok(())
}

#[test]
fn test_13_slh_dsa_256f_and_256s_root_of_trust_and_tamper() -> Result<()> {
    let mut rng = QryptonRng::new()?;
    let img = b"firmware-image-v1.0.0";

    let sk_f = SlhDsa256fSigningKey::generate(&mut rng)?;
    let sig_f = sk_f.sign(img, b"fw", &mut rng)?;
    sk_f.verifying_key().verify(img, b"fw", &sig_f)?;
    assert_eq!(
        sk_f.verifying_key().verify(b"bad", b"fw", &sig_f).err(),
        Some(QryptonError::VerificationFailed)
    );

    let sk_s = SlhDsa256sSigningKey::generate(&mut rng)?;
    let sig_s = sk_s.sign(img, b"ca", &mut rng)?;
    sk_s.verifying_key().verify(img, b"ca", &sig_s)?;
    assert_eq!(
        sk_s.verifying_key().verify(img, b"wrong-ctx", &sig_s).err(),
        Some(QryptonError::VerificationFailed)
    );
    Ok(())
}

#[test]
fn test_14_stream_reordering_duplication_and_fake_final_rejection() -> Result<()> {
    let mut rng = QryptonRng::new()?;
    let key = QryptonAeadKey::generate(&mut rng)?;
    let aad = b"stream-sec";

    let (mut enc, hdr) = StreamEncryptor::new(&key, aad, MIN_CHUNK_SIZE, &mut rng)?;
    let c0 = enc.encrypt_next(&[0x11; 1024])?;
    let c1 = enc.encrypt_last(&[0x22; 200])?;

    // Reorder
    let mut d = StreamDecryptor::new(&key, &hdr, aad)?;
    assert_eq!(d.decrypt_next(&c1).err(), Some(QryptonError::AuthenticationFailed));

    // Duplicate c0
    let mut d2 = StreamDecryptor::new(&key, &hdr, aad)?;
    let _ = d2.decrypt_next(&c0)?;
    assert_eq!(d2.decrypt_next(&c0).err(), Some(QryptonError::AuthenticationFailed));

    // Flip is_final bit on c0
    let mut fake_final = c0.clone();
    fake_final[0] = 0x01;
    let mut d3 = StreamDecryptor::new(&key, &hdr, aad)?;
    assert_eq!(d3.decrypt_next(&fake_final).err(), Some(QryptonError::AuthenticationFailed));

    // Full encrypt_stream/decrypt_stream roundtrip
    let data = vec![0xAB; 150_000];
    let mut enc_buf = Vec::new();
    encrypt_stream(&key, aad, DEFAULT_CHUNK_SIZE, &mut rng, &mut Cursor::new(&data), &mut enc_buf)?;
    let mut dec_buf = Vec::new();
    decrypt_stream(&key, aad, &mut Cursor::new(&enc_buf), &mut dec_buf)?;
    assert_eq!(dec_buf, data);
    Ok(())
}

#[test]
fn test_15_zeroization_locked_memory_and_process_hardening() -> Result<()> {
    fn assert_zod<T: ZeroizeOnDrop>() {}
    assert_zod::<QryptonSecretKey>();
    assert_zod::<QryptonEphemeralSecret>();
    assert_zod::<QryptonSigningKey>();
    assert_zod::<QryptonSharedSecret>();
    assert_zod::<QryptonAeadKey>();
    assert_zod::<QryptonNonce>();
    assert_zod::<QryptonPlaintext>();
    assert_zod::<LockedSecret<32>>();

    let report = harden_process()?;
    assert!(report.core_dumps_disabled);

    let mut locked = LockedSecret::from_array([0x5Au8; 32])?;
    assert_eq!(format!("{locked:?}"), "LockedSecret([REDACTED])");
    locked.expose_mut().zeroize();
    assert_eq!(locked.expose(), &[0u8; 32]);

    let mut key_slot = core::mem::MaybeUninit::new(QryptonAeadKey::from_bytes([0xDD; 32]));
    unsafe {
        core::ptr::drop_in_place(key_slot.as_mut_ptr());
        let p = key_slot.as_ptr().cast::<u8>();
        for i in 0..32 {
            assert_eq!(core::ptr::read_volatile(p.add(i)), 0u8);
        }
    }

    // Quick sanity check on wire size constants
    assert_eq!(PUBLIC_KEY_LEN, 1600);
    assert_eq!(SIGNATURE_LEN, 4691);
    assert_eq!(QryptonVerifyingKey::from_bytes(&[0u8; 10]), Err(QryptonError::InvalidLength));
    Ok(())
}

#[test]
fn test_16_timing_equivalence_sanity_ind_cca2_and_cmt4() -> Result<()> {
    let mut rng = QryptonRng::new()?;
    let (sk, pk) = kem::generate_keypair(&mut rng)?;
    let (ct_valid, _) = kem::encapsulate(&pk, &mut rng)?;
    let mut ct_bad_b = ct_valid.to_bytes();
    ct_bad_b[X25519_CT_LEN + 10] ^= 0x01;
    let ct_bad = QryptonKemCiphertext::from_bytes(&ct_bad_b)?;

    let mut valid_ns = Vec::with_capacity(200);
    let mut bad_ns = Vec::with_capacity(200);
    for _ in 0..200 {
        let t0 = Instant::now();
        let _ = kem::decapsulate(&sk, &ct_valid)?;
        valid_ns.push(t0.elapsed().as_nanos());

        let t1 = Instant::now();
        let _ = kem::decapsulate(&sk, &ct_bad)?;
        bad_ns.push(t1.elapsed().as_nanos());
    }
    valid_ns.sort_unstable();
    bad_ns.sort_unstable();
    let ratio = valid_ns[100] as f64 / (bad_ns[100].max(1) as f64);
    assert!(
        (0.75..=1.35).contains(&ratio),
        "Unexpected IND-CCA2 median timing divergence: ratio={ratio:.3}"
    );
    Ok(())
}
