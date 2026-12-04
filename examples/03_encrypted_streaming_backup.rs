//! Example 03: Encrypted Streaming Backup (Hybrid KEM + Forward-Secure STREAM AEAD)
//!
//! Encrypts a 4 MiB stream in 64 KiB chunks with per-chunk forward-secure key ratcheting,
//! measures real throughput, and proves truncation & trailing-byte attacks are rejected.

use qrypton::aead::DEFAULT_CHUNK_SIZE;
use qrypton::{QryptonError, QryptonRng, Result, kem, open_stream, seal_stream};
use std::io::Cursor;
use std::time::Instant;

fn main() -> Result<()> {
    let mut rng = QryptonRng::new()?;
    let (sk, pk) = kem::generate_keypair(&mut rng)?;
    let aad = b"backup=pg-dump-2026-12-04.sql.zst";

    let size_bytes = 4 * 1024 * 1024;
    let payload: Vec<u8> = (0..size_bytes).map(|i| ((i * 131 + 7) % 256) as u8).collect();

    let mut sealed = Vec::with_capacity(size_bytes + 8192);
    let t0 = Instant::now();
    let enc_n = seal_stream(
        &pk,
        aad,
        DEFAULT_CHUNK_SIZE,
        &mut rng,
        &mut Cursor::new(&payload),
        &mut sealed,
    )?;
    let enc_dt = t0.elapsed();

    let mut opened = Vec::with_capacity(size_bytes);
    let t1 = Instant::now();
    let dec_n = open_stream(&sk, aad, &mut Cursor::new(&sealed), &mut opened)?;
    let dec_dt = t1.elapsed();

    assert_eq!(enc_n, size_bytes as u64);
    assert_eq!(dec_n, size_bytes as u64);
    assert_eq!(opened, payload);

    let mib = size_bytes as f64 / (1024.0 * 1024.0);
    println!(
        "[stream] 4 MiB encrypted in {:.2} ms ({:.1} MiB/s) | wire={} B (overhead={} B, {:.3}%)",
        enc_dt.as_secs_f64() * 1e3,
        mib / enc_dt.as_secs_f64(),
        sealed.len(),
        sealed.len() - size_bytes,
        ((sealed.len() - size_bytes) as f64 / size_bytes as f64) * 100.0
    );
    println!(
        "[stream] 4 MiB decrypted in {:.2} ms ({:.1} MiB/s) | exact byte match OK",
        dec_dt.as_secs_f64() * 1e3,
        mib / dec_dt.as_secs_f64()
    );

    // Truncate last chunk -> must fail with AuthenticationFailed / InvalidLength.
    let truncated = &sealed[..sealed.len() - 65_000];
    let mut dummy = Vec::new();
    let trunc_err = open_stream(&sk, aad, &mut Cursor::new(truncated), &mut dummy);
    assert!(trunc_err.is_err());
    println!("[defense] Truncated stream rejected -> {:?}", trunc_err.err());

    // Append 1 trailing byte -> must fail with InvalidLength.
    let mut extended = sealed;
    extended.push(0x00);
    dummy.clear();
    let ext_err = open_stream(&sk, aad, &mut Cursor::new(&extended), &mut dummy);
    assert_eq!(ext_err.err(), Some(QryptonError::InvalidLength));
    println!("[defense] Trailing byte after final chunk rejected -> InvalidLength");
    Ok(())
}
