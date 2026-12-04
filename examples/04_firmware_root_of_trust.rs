//! Example 04: Stateless Hash-Based Root of Trust (FIPS 205 SLH-DSA-SHAKE-256f & 256s)
//!
//! Demonstrates signing firmware images and Root CA certificates using pure hash-based
//! post-quantum signatures (zero lattice or elliptic-curve hardness assumptions).

use qrypton::sig::root::{SlhDsa256fSigningKey, SlhDsa256sSigningKey};
use qrypton::{QryptonError, QryptonRng, Result};
use qrypton_demo::hex_prefix;
use std::time::Instant;

fn main() -> Result<()> {
    let mut rng = QryptonRng::new()?;
    let firmware = b"QRYPTON-BIOS-IMG v1.0.0 sha3-512=9e3f..c201";

    // 1. SLH-DSA-SHAKE-256f (fast signing — ideal for CI/CD firmware pipelines).
    let t0 = Instant::now();
    let sk_f = SlhDsa256fSigningKey::generate(&mut rng)?;
    let kg_f = t0.elapsed();

    let t1 = Instant::now();
    let sig_f = sk_f.sign(firmware, b"firmware-release", &mut rng)?;
    let s_f = t1.elapsed();

    let t2 = Instant::now();
    sk_f.verifying_key()
        .verify(firmware, b"firmware-release", &sig_f)?;
    let v_f = t2.elapsed();

    println!(
        "[SLH-DSA-SHAKE-256f] vk={} B (fp={}..), sig={} B | keygen={:.2} ms, sign={:.2} ms, verify={:.2} ms",
        sk_f.verifying_key().to_bytes().len(),
        hex_prefix(sk_f.verifying_key().fingerprint(), 6),
        sig_f.to_bytes().len(),
        kg_f.as_secs_f64() * 1e3,
        s_f.as_secs_f64() * 1e3,
        v_f.as_secs_f64() * 1e3
    );

    assert_eq!(
        sk_f.verifying_key()
            .verify(b"tampered-firmware", b"firmware-release", &sig_f)
            .err(),
        Some(QryptonError::VerificationFailed)
    );

    // 2. SLH-DSA-SHAKE-256s (compact signatures — ideal for offline Root CA / KSK).
    let t3 = Instant::now();
    let sk_s = SlhDsa256sSigningKey::generate(&mut rng)?;
    let kg_s = t3.elapsed();

    let t4 = Instant::now();
    let sig_s = sk_s.sign(firmware, b"root-ca-cert", &mut rng)?;
    let s_s = t4.elapsed();

    let t5 = Instant::now();
    sk_s.verifying_key()
        .verify(firmware, b"root-ca-cert", &sig_s)?;
    let v_s = t5.elapsed();

    println!(
        "[SLH-DSA-SHAKE-256s] vk={} B (fp={}..), sig={} B | keygen={:.2} ms, sign={:.2} ms, verify={:.2} ms",
        sk_s.verifying_key().to_bytes().len(),
        hex_prefix(sk_s.verifying_key().fingerprint(), 6),
        sig_s.to_bytes().len(),
        kg_s.as_secs_f64() * 1e3,
        s_s.as_secs_f64() * 1e3,
        v_s.as_secs_f64() * 1e3
    );
    Ok(())
}
