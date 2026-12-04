//! Ultra-Comprehensive JSON Telemetry Benchmark Engine for `code-alchemica/qrypton` v0.1.0.
//!
//! Collects:
//!  1. Raw per-iteration sample distributions (for scatter/dot plots + p50/p95/p99/mean/stddev)
//!  2. 11-point payload scaling curve (64 B .. 16 MiB) for CMT-4 AEAD & STREAM
//!  3. 5-point STREAM chunk-size sweep (4 KiB .. 1 MiB)
//!  4. Multi-core scaling curve across 1, 2, 4, 6, 8 threads (KEM, Signcryption, 64 KiB AEAD)
//!  5. Interleaved A/B constant-time & oracle-resistance distributions (1,000 samples each)
//!  6. Wire-size & percentage overhead scaling across 64 B .. 16 MiB
//!
//! Writes structured JSON to `results/benchmarks.json`.

use qrypton::aead::{self, DEFAULT_CHUNK_SIZE, decrypt_stream, encrypt_stream};
use qrypton::kem::{self, X25519_CT_LEN};
use qrypton::ratchet::{HandshakeInit, HandshakeResponse, QryptonSession};
use qrypton::sig::{self, ED25519_SIG_LEN};
use qrypton::sig::root::{SlhDsa256fSigningKey, SlhDsa256sSigningKey};
use qrypton::types::{NONCE_LEN, QryptonAeadKey, QryptonCiphertext, QryptonNonce};
use qrypton::{
    QryptonKemCiphertext, QryptonRng, QryptonSignature, Result, harden_process, open,
    open_authenticated, seal, seal_authenticated, seal_stream,
};
use serde::Serialize;
use std::fs;
use std::io::Cursor;
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Instant;

#[derive(Serialize)]
struct SampleReport {
    name: String,
    category: String,
    iters: usize,
    bytes_per_op: usize,
    min_us: f64,
    p50_us: f64,
    p95_us: f64,
    p99_us: f64,
    max_us: f64,
    mean_us: f64,
    stddev_us: f64,
    ops_per_sec: f64,
    mib_per_sec: Option<f64>,
    /// Up to 250 representative raw microsecond sample points for dot/scatter plotting.
    samples_us: Vec<f64>,
}

#[derive(Serialize)]
struct ScalingPoint {
    size_bytes: usize,
    label: String,
    aead_enc_us: f64,
    aead_enc_mib_s: f64,
    aead_dec_us: f64,
    aead_dec_mib_s: f64,
    stream_enc_us: f64,
    stream_enc_mib_s: f64,
    stream_dec_us: f64,
    stream_dec_mib_s: f64,
}

#[derive(Serialize)]
struct ChunkPoint {
    chunk_size_bytes: u32,
    label: String,
    enc_mib_s: f64,
    dec_mib_s: f64,
    enc_ms: f64,
    dec_ms: f64,
    overhead_bytes: usize,
}

#[derive(Serialize)]
struct MulticorePoint {
    threads: usize,
    kem_encaps_ops_s: f64,
    signcrypt_open_ops_s: f64,
    aead_64k_gib_s: f64,
}

#[derive(Serialize)]
struct SideChannelPair {
    name: String,
    label_a: String,
    label_b: String,
    median_a_us: f64,
    median_b_us: f64,
    mean_a_us: f64,
    mean_b_us: f64,
    welch_t: f64,
    samples_a_us: Vec<f64>,
    samples_b_us: Vec<f64>,
}

#[derive(Serialize)]
struct WirePoint {
    plaintext_bytes: usize,
    label: String,
    anon_total: usize,
    anon_overhead_pct: f64,
    signcrypted_total: usize,
    signcrypted_overhead_pct: f64,
    stream_total: usize,
    stream_overhead_pct: f64,
}

#[derive(Serialize)]
struct FullReport {
    primitives: Vec<SampleReport>,
    payload_scaling: Vec<ScalingPoint>,
    chunk_scaling: Vec<ChunkPoint>,
    multicore: Vec<MulticorePoint>,
    side_channel: Vec<SideChannelPair>,
    wire_scaling: Vec<WirePoint>,
}

fn collect<F>(
    name: &str,
    category: &str,
    warmup: usize,
    iters: usize,
    bytes_per_op: usize,
    mut f: F,
) -> Result<SampleReport>
where
    F: FnMut() -> Result<()>,
{
    for _ in 0..warmup {
        f()?;
    }
    let mut raw = Vec::with_capacity(iters);
    for _ in 0..iters {
        let t0 = Instant::now();
        f()?;
        raw.push(t0.elapsed().as_nanos() as f64 / 1_000.0);
    }
    let mut sorted = raw.clone();
    sorted.sort_by(f64::total_cmp);

    let n = sorted.len().max(1);
    let mean = sorted.iter().sum::<f64>() / n as f64;
    let var = sorted.iter().map(|&x| (x - mean) * (x - mean)).sum::<f64>() / n as f64;
    let pct = |p: f64| sorted[((n as f64 * p).floor() as usize).min(n - 1)];

    let p50 = pct(0.50);
    let ops = if p50 > 0.0 { 1_000_000.0 / p50 } else { 0.0 };
    let mib = if bytes_per_op > 0 && p50 > 0.0 {
        Some((bytes_per_op as f64 / (1024.0 * 1024.0)) / (p50 / 1_000_000.0))
    } else {
        None
    };

    // Keep up to 250 evenly spaced raw samples for dot-plot clarity without huge JSON.
    let stride = (raw.len() / 250).max(1);
    let kept: Vec<f64> = raw.iter().step_by(stride).take(250).copied().collect();

    Ok(SampleReport {
        name: name.to_string(),
        category: category.to_string(),
        iters,
        bytes_per_op,
        min_us: sorted[0],
        p50_us: p50,
        p95_us: pct(0.95),
        p99_us: pct(0.99),
        max_us: sorted[n - 1],
        mean_us: mean,
        stddev_us: var.sqrt(),
        ops_per_sec: ops,
        mib_per_sec: mib,
        samples_us: kept,
    })
}

fn welch_t_stat(a: &[f64], b: &[f64]) -> (f64, f64, f64) {
    let mean_a = a.iter().sum::<f64>() / a.len() as f64;
    let mean_b = b.iter().sum::<f64>() / b.len() as f64;
    let var_a = a.iter().map(|&x| (x - mean_a).powi(2)).sum::<f64>() / (a.len() - 1) as f64;
    let var_b = b.iter().map(|&x| (x - mean_b).powi(2)).sum::<f64>() / (b.len() - 1) as f64;
    let se = (var_a / a.len() as f64 + var_b / b.len() as f64).sqrt();
    let t = if se > 0.0 { (mean_a - mean_b) / se } else { 0.0 };
    (mean_a, mean_b, t)
}

fn median(xs: &[f64]) -> f64 {
    let mut s = xs.to_vec();
    s.sort_by(f64::total_cmp);
    s[s.len() / 2]
}

fn size_label(sz: usize) -> String {
    if sz >= 1024 * 1024 {
        format!("{} MiB", sz / (1024 * 1024))
    } else if sz >= 1024 {
        format!("{} KiB", sz / 1024)
    } else {
        format!("{sz} B")
    }
}

fn main() -> Result<()> {
    let _ = harden_process()?;
    let mut rng = QryptonRng::new()?;
    let aad = b"qrypton-telemetry-v0.1.0";

    eprintln!("[1/6] Measuring primitive & protocol sample distributions...");
    let (kem_sk, kem_pk) = kem::generate_keypair(&mut rng)?;
    let (kem_ct, _) = kem::encapsulate(&kem_pk, &mut rng)?;
    let mut bad_kem_b = kem_ct.to_bytes();
    bad_kem_b[X25519_CT_LEN + 42] ^= 0x01;
    let kem_ct_bad = QryptonKemCiphertext::from_bytes(&bad_kem_b)?;

    let (sig_sk, sig_vk) = sig::generate_keypair(&mut rng)?;
    let msg_1k = vec![0x42u8; 1024];
    let valid_sig = sig::sign(&sig_sk, &msg_1k, b"bench", &mut rng)?;
    let anon_1k = seal(&kem_pk, &msg_1k, aad, &mut rng)?;
    let auth_1k = seal_authenticated(&sig_sk, &kem_pk, &msg_1k, aad, &mut rng)?;

    let (pending, hs_init) = QryptonSession::initiate(&kem_pk, b"ratchet", &mut rng)?;
    let (mut bob, hs_resp) = QryptonSession::respond(
        &kem_sk,
        &HandshakeInit::from_bytes(&hs_init.to_bytes())?,
        b"ratchet",
        &mut rng,
    )?;
    let mut alice = pending.finish(&HandshakeResponse::from_bytes(&hs_resp.to_bytes())?)?;

    let slh_f = SlhDsa256fSigningKey::generate(&mut rng)?;
    let slh_f_sig = slh_f.sign(&msg_1k, b"root", &mut rng)?;
    let slh_s = SlhDsa256sSigningKey::generate(&mut rng)?;
    let slh_s_sig = slh_s.sign(&msg_1k, b"root", &mut rng)?;

    let aead_key = QryptonAeadKey::generate(&mut rng)?;
    let ct_1k = aead::encrypt(&aead_key, QryptonNonce::generate(&mut rng)?, &msg_1k, aad)?;

    let primitives = vec![
        collect("CMT-4 AEAD Decrypt (1 KiB)", "AEAD", 50, 500, 1024, || {
            let _ = aead::decrypt(&aead_key, &ct_1k, aad)?;
            Ok(())
        })?,
        collect("CMT-4 AEAD Encrypt (1 KiB)", "AEAD", 50, 500, 1024, || {
            let _ = aead::encrypt(&aead_key, QryptonNonce::generate(&mut rng)?, &msg_1k, aad)?;
            Ok(())
        })?,
        collect("PQ Ratchet Sym Msg (1 KiB)", "Ratchet", 30, 400, 1024, || {
            let w = alice.encrypt_message(&msg_1k, aad)?;
            let _ = bob.decrypt_message(&w, aad)?;
            Ok(())
        })?,
        collect("Hybrid KEM KeyGen", "KEM", 20, 300, 0, || {
            let _ = kem::generate_keypair(&mut rng)?;
            Ok(())
        })?,
        collect("Hybrid KEM Encapsulate", "KEM", 20, 300, 0, || {
            let _ = kem::encapsulate(&kem_pk, &mut rng)?;
            Ok(())
        })?,
        collect("Hybrid KEM Decapsulate", "KEM", 20, 300, 0, || {
            let _ = kem::decapsulate(&kem_sk, &kem_ct)?;
            Ok(())
        })?,
        collect("Envelope Seal Anon (1 KiB)", "Envelope", 15, 250, 1024, || {
            let _ = seal(&kem_pk, &msg_1k, aad, &mut rng)?;
            Ok(())
        })?,
        collect("Envelope Open Anon (1 KiB)", "Envelope", 15, 250, 1024, || {
            let _ = open(&kem_sk, &anon_1k, aad)?;
            Ok(())
        })?,
        collect("Hybrid Sig Verify (AND)", "Signature", 15, 250, 0, || {
            sig::verify(&sig_vk, &msg_1k, b"bench", &valid_sig)
        })?,
        collect("Hybrid Sig KeyGen", "Signature", 15, 250, 0, || {
            let _ = sig::generate_keypair(&mut rng)?;
            Ok(())
        })?,
        collect("Envelope Open Auth (1 KiB)", "Envelope", 15, 250, 1024, || {
            let _ = open_authenticated(&sig_vk, &kem_sk, &auth_1k, aad)?;
            Ok(())
        })?,
        collect("PQ Ratchet KEM Step (1 KiB)", "Ratchet", 15, 200, 1024, || {
            let w = alice.ratchet_send(&msg_1k, aad, &mut rng)?;
            let _ = bob.decrypt_message(&w, aad)?;
            Ok(())
        })?,
        collect("Hybrid Sig Sign (det.)", "Signature", 15, 250, 0, || {
            let _ = sig_sk.sign_deterministic(&msg_1k, b"bench")?;
            Ok(())
        })?,
        collect("Hybrid Sig Sign (hedged)", "Signature", 15, 250, 0, || {
            let _ = sig::sign(&sig_sk, &msg_1k, b"bench", &mut rng)?;
            Ok(())
        })?,
        collect("PQ Ratchet Handshake", "Ratchet", 10, 150, 0, || {
            let (p, hi) = QryptonSession::initiate(&kem_pk, b"hs", &mut rng)?;
            let (_b, hr) = QryptonSession::respond(&kem_sk, &hi, b"hs", &mut rng)?;
            let _a = p.finish(&hr)?;
            Ok(())
        })?,
        collect("SLH-DSA-256s Verify", "Root-of-Trust", 5, 80, 0, || {
            slh_s.verifying_key().verify(&msg_1k, b"root", &slh_s_sig)
        })?,
        collect("Envelope Seal Auth (1 KiB)", "Envelope", 15, 250, 1024, || {
            let _ = seal_authenticated(&sig_sk, &kem_pk, &msg_1k, aad, &mut rng)?;
            Ok(())
        })?,
        collect("SLH-DSA-256f Verify", "Root-of-Trust", 5, 80, 0, || {
            slh_f.verifying_key().verify(&msg_1k, b"root", &slh_f_sig)
        })?,
        collect("SLH-DSA-256f KeyGen", "Root-of-Trust", 3, 30, 0, || {
            let _ = SlhDsa256fSigningKey::generate(&mut rng)?;
            Ok(())
        })?,
        collect("SLH-DSA-256f Sign", "Root-of-Trust", 2, 12, 0, || {
            let _ = slh_f.sign(&msg_1k, b"root", &mut rng)?;
            Ok(())
        })?,
    ];

    // -----------------------------------------------------------------------
    // 2. 11-Point Payload Scaling Curve (64 B .. 16 MiB)
    // -----------------------------------------------------------------------
    eprintln!("[2/6] Measuring 11-point payload scaling curve (64 B .. 16 MiB)...");
    let sizes: &[(usize, usize)] = &[
        (64, 500),
        (256, 500),
        (1024, 400),
        (4096, 300),
        (16_384, 200),
        (65_536, 150),
        (262_144, 60),
        (524_288, 40),
        (1_048_576, 30),
        (4_194_304, 15),
        (16_777_216, 8),
    ];
    let mut payload_scaling = Vec::with_capacity(sizes.len());
    for &(sz, iters) in sizes {
        let data = vec![0x3Au8; sz];
        let ct = aead::encrypt(&aead_key, QryptonNonce::generate(&mut rng)?, &data, aad)?;
        let mut s_enc_buf = Vec::with_capacity(sz + 65_536);
        encrypt_stream(&aead_key, aad, DEFAULT_CHUNK_SIZE, &mut rng, &mut Cursor::new(&data), &mut s_enc_buf)?;

        let ae = collect("ae", "scale", 3, iters, sz, || {
            let _ = aead::encrypt(&aead_key, QryptonNonce::generate(&mut rng)?, &data, aad)?;
            Ok(())
        })?;
        let ad = collect("ad", "scale", 3, iters, sz, || {
            let _ = aead::decrypt(&aead_key, &ct, aad)?;
            Ok(())
        })?;
        let se = collect("se", "scale", 2, (iters / 2).max(5), sz, || {
            let mut out = Vec::with_capacity(sz + 65_536);
            let _ = encrypt_stream(&aead_key, aad, DEFAULT_CHUNK_SIZE, &mut rng, &mut Cursor::new(&data), &mut out)?;
            Ok(())
        })?;
        let sd = collect("sd", "scale", 2, (iters / 2).max(5), sz, || {
            let mut out = Vec::with_capacity(sz);
            let _ = decrypt_stream(&aead_key, aad, &mut Cursor::new(&s_enc_buf), &mut out)?;
            Ok(())
        })?;

        payload_scaling.push(ScalingPoint {
            size_bytes: sz,
            label: size_label(sz),
            aead_enc_us: ae.p50_us,
            aead_enc_mib_s: ae.mib_per_sec.unwrap_or(0.0),
            aead_dec_us: ad.p50_us,
            aead_dec_mib_s: ad.mib_per_sec.unwrap_or(0.0),
            stream_enc_us: se.p50_us,
            stream_enc_mib_s: se.mib_per_sec.unwrap_or(0.0),
            stream_dec_us: sd.p50_us,
            stream_dec_mib_s: sd.mib_per_sec.unwrap_or(0.0),
        });
    }

    // -----------------------------------------------------------------------
    // 3. STREAM Chunk-Size Sweep (4 KiB .. 1 MiB on 8 MiB payload)
    // -----------------------------------------------------------------------
    eprintln!("[3/6] Measuring STREAM chunk-size sweep (4 KiB .. 1 MiB)...");
    let payload_8m = vec![0x66u8; 8 * 1024 * 1024];
    let mut chunk_scaling = Vec::new();
    for &cs in &[4096u32, 16_384, 65_536, 262_144, 1_048_576] {
        let mut wire = Vec::with_capacity(payload_8m.len() + 262_144);
        encrypt_stream(&aead_key, aad, cs, &mut rng, &mut Cursor::new(&payload_8m), &mut wire)?;
        let overhead = wire.len() - payload_8m.len();

        let se = collect("cs_e", "chunk", 2, 10, payload_8m.len(), || {
            let mut out = Vec::with_capacity(wire.len());
            let _ = encrypt_stream(&aead_key, aad, cs, &mut rng, &mut Cursor::new(&payload_8m), &mut out)?;
            Ok(())
        })?;
        let sd = collect("cs_d", "chunk", 2, 10, payload_8m.len(), || {
            let mut out = Vec::with_capacity(payload_8m.len());
            let _ = decrypt_stream(&aead_key, aad, &mut Cursor::new(&wire), &mut out)?;
            Ok(())
        })?;
        chunk_scaling.push(ChunkPoint {
            chunk_size_bytes: cs,
            label: size_label(cs as usize),
            enc_mib_s: se.mib_per_sec.unwrap_or(0.0),
            dec_mib_s: sd.mib_per_sec.unwrap_or(0.0),
            enc_ms: se.p50_us / 1_000.0,
            dec_ms: sd.p50_us / 1_000.0,
            overhead_bytes: overhead,
        });
    }

    // -----------------------------------------------------------------------
    // 4. Multi-Core Parallel Scaling (1, 2, 4, 6, 8 threads)
    // -----------------------------------------------------------------------
    eprintln!("[4/6] Measuring multi-core parallel scaling (1..8 threads)...");
    let kem_pk_arc = Arc::new(kem_pk.clone());
    let kem_seed_arc = Arc::new(kem_sk.export_seed()?);
    let sig_vk_arc = Arc::new(sig_vk.clone());
    let auth_1k_arc = Arc::new(auth_1k.clone());
    let p64k_arc = Arc::new(vec![0x77u8; 65_536]);

    let mut multicore = Vec::new();
    for &threads in &[1usize, 2, 4, 6, 8] {
        // 4a. Hybrid KEM Encapsulate parallel ops/s
        let ops_per_t_kem = 200usize;
        let barrier = Arc::new(Barrier::new(threads));
        let mut hs = Vec::with_capacity(threads);
        for _ in 0..threads {
            let pk_c = Arc::clone(&kem_pk_arc);
            let b_c = Arc::clone(&barrier);
            hs.push(thread::spawn(move || -> Result<f64> {
                let mut trng = QryptonRng::new()?;
                b_c.wait();
                let t0 = Instant::now();
                for _ in 0..ops_per_t_kem {
                    let _ = kem::encapsulate(&pk_c, &mut trng)?;
                }
                Ok(t0.elapsed().as_secs_f64())
            }));
        }
        let mut max_dt_kem = 0.0f64;
        for h in hs {
            let dt = h.join().expect("thread")?;
            if dt > max_dt_kem {
                max_dt_kem = dt;
            }
        }
        let kem_ops_s = (threads * ops_per_t_kem) as f64 / max_dt_kem;

        // 4b. Signcrypted OpenAuthenticated parallel ops/s
        let ops_per_t_open = 120usize;
        let barrier2 = Arc::new(Barrier::new(threads));
        let mut hs2 = Vec::with_capacity(threads);
        for _ in 0..threads {
            let seed_c = Arc::clone(&kem_seed_arc);
            let vk_c = Arc::clone(&sig_vk_arc);
            let wire_c = Arc::clone(&auth_1k_arc);
            let b_c = Arc::clone(&barrier2);
            hs2.push(thread::spawn(move || -> Result<f64> {
                let local_sk = qrypton::QryptonSecretKey::from_seed(&seed_c)?;
                b_c.wait();
                let t0 = Instant::now();
                for _ in 0..ops_per_t_open {
                    let _ = open_authenticated(&vk_c, &local_sk, &wire_c, aad)?;
                }
                Ok(t0.elapsed().as_secs_f64())
            }));
        }
        let mut max_dt_open = 0.0f64;
        for h in hs2 {
            let dt = h.join().expect("thread")?;
            if dt > max_dt_open {
                max_dt_open = dt;
            }
        }
        let open_ops_s = (threads * ops_per_t_open) as f64 / max_dt_open;

        // 4c. CMT-4 AEAD 64 KiB parallel GiB/s
        let ops_per_t_aead = 400usize;
        let barrier3 = Arc::new(Barrier::new(threads));
        let mut hs3 = Vec::with_capacity(threads);
        for _ in 0..threads {
            let p_c = Arc::clone(&p64k_arc);
            let b_c = Arc::clone(&barrier3);
            hs3.push(thread::spawn(move || -> Result<f64> {
                let mut trng = QryptonRng::new()?;
                let k = QryptonAeadKey::generate(&mut trng)?;
                b_c.wait();
                let t0 = Instant::now();
                for _ in 0..ops_per_t_aead {
                    let _ = aead::encrypt(&k, QryptonNonce::generate(&mut trng)?, &p_c, aad)?;
                }
                Ok(t0.elapsed().as_secs_f64())
            }));
        }
        let mut max_dt_aead = 0.0f64;
        for h in hs3 {
            let dt = h.join().expect("thread")?;
            if dt > max_dt_aead {
                max_dt_aead = dt;
            }
        }
        let total_gib = (threads * ops_per_t_aead * 65_536) as f64 / (1024.0 * 1024.0 * 1024.0);
        let aead_gib_s = total_gib / max_dt_aead;

        multicore.push(MulticorePoint {
            threads,
            kem_encaps_ops_s: kem_ops_s,
            signcrypt_open_ops_s: open_ops_s,
            aead_64k_gib_s: aead_gib_s,
        });
    }

    // -----------------------------------------------------------------------
    // 5. Side-Channel / Constant-Time Interleaved A/B Telemetry (1,000 samples)
    // -----------------------------------------------------------------------
    eprintln!("[5/6] Measuring 1,000-sample interleaved side-channel distributions...");
    let n_sc = 1000usize;

    // 5a. IND-CCA2 ML-KEM Valid vs Implicit Rejection
    let mut kem_a = Vec::with_capacity(n_sc);
    let mut kem_b = Vec::with_capacity(n_sc);
    for _ in 0..50 {
        let _ = kem::decapsulate(&kem_sk, &kem_ct)?;
        let _ = kem::decapsulate(&kem_sk, &kem_ct_bad)?;
    }
    for i in 0..n_sc {
        if i % 2 == 0 {
            let t0 = Instant::now();
            let _ = kem::decapsulate(&kem_sk, &kem_ct)?;
            kem_a.push(t0.elapsed().as_nanos() as f64 / 1_000.0);
            let t1 = Instant::now();
            let _ = kem::decapsulate(&kem_sk, &kem_ct_bad)?;
            kem_b.push(t1.elapsed().as_nanos() as f64 / 1_000.0);
        } else {
            let t1 = Instant::now();
            let _ = kem::decapsulate(&kem_sk, &kem_ct_bad)?;
            kem_b.push(t1.elapsed().as_nanos() as f64 / 1_000.0);
            let t0 = Instant::now();
            let _ = kem::decapsulate(&kem_sk, &kem_ct)?;
            kem_a.push(t0.elapsed().as_nanos() as f64 / 1_000.0);
        }
    }
    let (ma1, mb1, t1) = welch_t_stat(&kem_a, &kem_b);

    // 5b. CMT-4 AEAD Bad Commit Tag vs Bad Poly1305 Tag
    let mut bad_commit_wire = ct_1k.to_bytes();
    bad_commit_wire[NONCE_LEN + 5] ^= 0x01;
    let ct_bad_commit = QryptonCiphertext::from_bytes(&bad_commit_wire)?;
    let mut bad_mac_wire = ct_1k.to_bytes();
    let last_idx = bad_mac_wire.len() - 1;
    bad_mac_wire[last_idx] ^= 0x01;
    let ct_bad_mac = QryptonCiphertext::from_bytes(&bad_mac_wire)?;

    let mut aead_a = Vec::with_capacity(n_sc);
    let mut aead_b = Vec::with_capacity(n_sc);
    for _ in 0..100 {
        let _ = aead::decrypt(&aead_key, &ct_bad_commit, aad);
        let _ = aead::decrypt(&aead_key, &ct_bad_mac, aad);
    }
    for i in 0..n_sc {
        if i % 2 == 0 {
            let t0 = Instant::now();
            let _ = aead::decrypt(&aead_key, &ct_bad_commit, aad);
            aead_a.push(t0.elapsed().as_nanos() as f64 / 1_000.0);
            let t1 = Instant::now();
            let _ = aead::decrypt(&aead_key, &ct_bad_mac, aad);
            aead_b.push(t1.elapsed().as_nanos() as f64 / 1_000.0);
        } else {
            let t1 = Instant::now();
            let _ = aead::decrypt(&aead_key, &ct_bad_mac, aad);
            aead_b.push(t1.elapsed().as_nanos() as f64 / 1_000.0);
            let t0 = Instant::now();
            let _ = aead::decrypt(&aead_key, &ct_bad_commit, aad);
            aead_a.push(t0.elapsed().as_nanos() as f64 / 1_000.0);
        }
    }
    let (ma2, mb2, t2) = welch_t_stat(&aead_a, &aead_b);

    // 5c. Hybrid Signature Verify: Bad Ed25519 vs Bad ML-DSA-87 (Non-Short-Circuiting AND)
    let mut bad_ed_b = valid_sig.to_bytes();
    bad_ed_b[5] ^= 0x01;
    let bad_ed = QryptonSignature::from_bytes(&bad_ed_b)?;
    let mut bad_ml_b = valid_sig.to_bytes();
    bad_ml_b[ED25519_SIG_LEN + 120] ^= 0x01;
    let bad_ml = QryptonSignature::from_bytes(&bad_ml_b)?;

    let mut sig_a = Vec::with_capacity(500);
    let mut sig_b = Vec::with_capacity(500);
    for _ in 0..30 {
        let _ = sig::verify(&sig_vk, &msg_1k, b"bench", &bad_ed);
        let _ = sig::verify(&sig_vk, &msg_1k, b"bench", &bad_ml);
    }
    for i in 0..500 {
        if i % 2 == 0 {
            let t0 = Instant::now();
            let _ = sig::verify(&sig_vk, &msg_1k, b"bench", &bad_ed);
            sig_a.push(t0.elapsed().as_nanos() as f64 / 1_000.0);
            let t1 = Instant::now();
            let _ = sig::verify(&sig_vk, &msg_1k, b"bench", &bad_ml);
            sig_b.push(t1.elapsed().as_nanos() as f64 / 1_000.0);
        } else {
            let t1 = Instant::now();
            let _ = sig::verify(&sig_vk, &msg_1k, b"bench", &bad_ml);
            sig_b.push(t1.elapsed().as_nanos() as f64 / 1_000.0);
            let t0 = Instant::now();
            let _ = sig::verify(&sig_vk, &msg_1k, b"bench", &bad_ed);
            sig_a.push(t0.elapsed().as_nanos() as f64 / 1_000.0);
        }
    }
    let (ma3, mb3, t3) = welch_t_stat(&sig_a, &sig_b);

    let side_channel = vec![
        SideChannelPair {
            name: "ML-KEM-1024 IND-CCA2 Decapsulation".to_string(),
            label_a: "Valid CT".to_string(),
            label_b: "Implicit Reject CT".to_string(),
            median_a_us: median(&kem_a),
            median_b_us: median(&kem_b),
            mean_a_us: ma1,
            mean_b_us: mb1,
            welch_t: t1,
            samples_a_us: kem_a.iter().step_by(2).copied().collect(),
            samples_b_us: kem_b.iter().step_by(2).copied().collect(),
        },
        SideChannelPair {
            name: "CMT-4 AEAD Rejection Path".to_string(),
            label_a: "Bad Commit Tag".to_string(),
            label_b: "Bad Poly1305 Tag".to_string(),
            median_a_us: median(&aead_a),
            median_b_us: median(&aead_b),
            mean_a_us: ma2,
            mean_b_us: mb2,
            welch_t: t2,
            samples_a_us: aead_a.iter().step_by(2).copied().collect(),
            samples_b_us: aead_b.iter().step_by(2).copied().collect(),
        },
        SideChannelPair {
            name: "Hybrid Sig Non-Short-Circuit AND".to_string(),
            label_a: "Bad Ed25519 Half".to_string(),
            label_b: "Bad ML-DSA-87 Half".to_string(),
            median_a_us: median(&sig_a),
            median_b_us: median(&sig_b),
            mean_a_us: ma3,
            mean_b_us: mb3,
            welch_t: t3,
            samples_a_us: sig_a,
            samples_b_us: sig_b,
        },
    ];

    // -----------------------------------------------------------------------
    // 6. Wire Overhead Scaling Curve (64 B .. 16 MiB)
    // -----------------------------------------------------------------------
    eprintln!("[6/6] Computing wire-format overhead curve...");
    let wire_sizes = [64usize, 256, 1024, 4096, 16_384, 65_536, 262_144, 1_048_576, 4_194_304, 16_777_216];
    let mut wire_scaling = Vec::with_capacity(wire_sizes.len());
    for sz in wire_sizes {
        let data = vec![0x11u8; sz];
        let a_len = seal(&kem_pk, &data, aad, &mut rng)?.len();
        let s_len = seal_authenticated(&sig_sk, &kem_pk, &data, aad, &mut rng)?.len();
        let mut st_buf = Vec::new();
        seal_stream(&kem_pk, aad, DEFAULT_CHUNK_SIZE, &mut rng, &mut Cursor::new(&data), &mut st_buf)?;
        let st_len = st_buf.len();
        wire_scaling.push(WirePoint {
            plaintext_bytes: sz,
            label: size_label(sz),
            anon_total: a_len,
            anon_overhead_pct: ((a_len - sz) as f64 / sz as f64) * 100.0,
            signcrypted_total: s_len,
            signcrypted_overhead_pct: ((s_len - sz) as f64 / sz as f64) * 100.0,
            stream_total: st_len,
            stream_overhead_pct: ((st_len - sz) as f64 / sz as f64) * 100.0,
        });
    }

    let full = FullReport {
        primitives,
        payload_scaling,
        chunk_scaling,
        multicore,
        side_channel,
        wire_scaling,
    };

    fs::create_dir_all("results").map_err(|_| qrypton::QryptonError::Io)?;
    let json = serde_json::to_string_pretty(&full).map_err(|_| qrypton::QryptonError::Io)?;
    fs::write("results/benchmarks.json", json).map_err(|_| qrypton::QryptonError::Io)?;
    eprintln!("Wrote results/benchmarks.json successfully!");
    Ok(())
}
