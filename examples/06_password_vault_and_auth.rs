//! Example 06: Zero-Trust Password Security with Qrypton + Argon2id
//!
//! Demonstrates two production password architectures:
//!  1. **Password-Based Encryption (PBE) / Encrypted Key Backup**:
//!     Stretches a human password with Argon2id (64 MiB, 3 iterations, 1 lane) + random salt
//!     from `QryptonRng` -> `QryptonAeadKey`, then encrypts a Qrypton KEM secret seed (96 B)
//!     using CMT-4 Key-Committing AEAD with KDF parameters bound into AAD (prevents KDF
//!     parameter downgrade attacks).
//!  2. **Database Password Authentication with Post-Quantum Pepper-at-Rest**:
//!     Hashes a user password with Argon2id, then wraps the hash with a server-side Qrypton
//!     pepper key bound to `user_id` in AAD — preventing offline GPU cracking on DB dump AND
//!     blocking cross-user hash-swap attacks.

use argon2::{
    Algorithm, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier, Version,
    password_hash::SaltString,
};
use qrypton::aead;
use qrypton::kem;
use qrypton::types::{QryptonAeadKey, QryptonCiphertext, QryptonNonce};
use qrypton::{QryptonError, QryptonRng, QryptonSecretKey, Result};
use zeroize::{Zeroize, Zeroizing};

/// OWASP-recommended Argon2id parameters: 64 MiB memory, 3 iterations, 1 lane.
const ARGON2_M_KIB: u32 = 65_536;
const ARGON2_T_COST: u32 = 3;
const ARGON2_P_LANES: u32 = 1;
const PBE_SALT_LEN: usize = 32;

/// Self-describing wire envelope for Password-Based Encryption:
/// `magic("QPBE") || m_kib(u32 BE) || t_cost(u32 BE) || p_lanes(u32 BE) || salt(32 B) || aead_ct`.
fn pbe_encrypt(
    password: &[u8],
    plaintext: &[u8],
    context: &[u8],
    rng: &mut QryptonRng,
) -> Result<Vec<u8>> {
    let salt = rng.bytes::<PBE_SALT_LEN>()?;

    // Header binds exact Argon2id parameters & salt into AAD to block KDF downgrade attacks.
    let mut header = Vec::with_capacity(4 + 12 + PBE_SALT_LEN);
    header.extend_from_slice(b"QPBE");
    header.extend_from_slice(&ARGON2_M_KIB.to_be_bytes());
    header.extend_from_slice(&ARGON2_T_COST.to_be_bytes());
    header.extend_from_slice(&ARGON2_P_LANES.to_be_bytes());
    header.extend_from_slice(salt.as_slice());

    let params = Params::new(ARGON2_M_KIB, ARGON2_T_COST, ARGON2_P_LANES, Some(32))
        .map_err(|_| QryptonError::CryptoFailure)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut raw_key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(password, salt.as_slice(), raw_key.as_mut_slice())
        .map_err(|_| QryptonError::CryptoFailure)?;
    let aead_key = QryptonAeadKey::from_bytes(*raw_key);

    let mut aad = header.clone();
    aad.extend_from_slice(context);

    let nonce = QryptonNonce::generate(rng)?;
    let ct = aead::encrypt(&aead_key, nonce, plaintext, &aad)?;

    let mut wire = header;
    wire.extend_from_slice(&ct.to_bytes());
    Ok(wire)
}

fn pbe_decrypt(
    password: &[u8],
    wire: &[u8],
    context: &[u8],
) -> Result<qrypton::QryptonPlaintext> {
    let hdr_len = 4 + 12 + PBE_SALT_LEN;
    if wire.len() < hdr_len {
        return Err(QryptonError::InvalidLength);
    }
    let (header, ct_bytes) = wire.split_at(hdr_len);
    if &header[0..4] != b"QPBE" {
        return Err(QryptonError::InvalidEncoding);
    }
    let m_kib = u32::from_be_bytes(header[4..8].try_into().map_err(|_| QryptonError::InvalidLength)?);
    let t_cost = u32::from_be_bytes(header[8..12].try_into().map_err(|_| QryptonError::InvalidLength)?);
    let p_lanes = u32::from_be_bytes(header[12..16].try_into().map_err(|_| QryptonError::InvalidLength)?);
    let salt = &header[16..hdr_len];

    // Enforce minimum security floor against KDF downgrade attacks!
    if m_kib < 16_384 || t_cost < 2 || p_lanes == 0 {
        return Err(QryptonError::InvalidEncoding);
    }

    let params = Params::new(m_kib, t_cost, p_lanes, Some(32))
        .map_err(|_| QryptonError::InvalidEncoding)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut raw_key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(password, salt, raw_key.as_mut_slice())
        .map_err(|_| QryptonError::CryptoFailure)?;
    let aead_key = QryptonAeadKey::from_bytes(*raw_key);

    let mut aad = header.to_vec();
    aad.extend_from_slice(context);
    let ct = QryptonCiphertext::from_bytes(ct_bytes)?;
    aead::decrypt(&aead_key, &ct, &aad)
}

/// Hash a user password with Argon2id and wrap the PHC hash with a server-side Qrypton pepper key.
fn store_user_password(
    pepper_key: &QryptonAeadKey,
    user_id: &str,
    password: &[u8],
    rng: &mut QryptonRng,
) -> Result<Vec<u8>> {
    let salt_raw = rng.bytes::<16>()?;
    let salt = SaltString::encode_b64(salt_raw.as_slice()).map_err(|_| QryptonError::CryptoFailure)?;
    let params = Params::new(ARGON2_M_KIB, ARGON2_T_COST, ARGON2_P_LANES, Some(32))
        .map_err(|_| QryptonError::CryptoFailure)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let phc = Zeroizing::new(
        argon2
            .hash_password(password, &salt)
            .map_err(|_| QryptonError::CryptoFailure)?
            .to_string(),
    );

    let aad = format!("qrypton-pwd-hash-v1|user={user_id}");
    let nonce = QryptonNonce::generate(rng)?;
    let ct = aead::encrypt(pepper_key, nonce, phc.as_bytes(), aad.as_bytes())?;
    Ok(ct.to_bytes())
}

/// Verify a user password against the encrypted DB record (blocks offline DB cracking & user-swap).
fn verify_user_password(
    pepper_key: &QryptonAeadKey,
    user_id: &str,
    candidate_password: &[u8],
    stored_record: &[u8],
) -> Result<bool> {
    let aad = format!("qrypton-pwd-hash-v1|user={user_id}");
    let ct = QryptonCiphertext::from_bytes(stored_record)?;
    let phc_pt = aead::decrypt(pepper_key, &ct, aad.as_bytes())?;
    let phc_str = core::str::from_utf8(phc_pt.as_slice()).map_err(|_| QryptonError::InvalidEncoding)?;
    let parsed = PasswordHash::new(phc_str).map_err(|_| QryptonError::InvalidEncoding)?;

    Ok(Argon2::default()
        .verify_password(candidate_password, &parsed)
        .is_ok())
}

/// Rotate the server-side pepper key without needing the user's plaintext password.
fn rotate_pepper_key(
    old_pepper: &QryptonAeadKey,
    new_pepper: &QryptonAeadKey,
    user_id: &str,
    stored_record: &[u8],
    rng: &mut QryptonRng,
) -> Result<Vec<u8>> {
    let aad = format!("qrypton-pwd-hash-v1|user={user_id}");
    let ct = QryptonCiphertext::from_bytes(stored_record)?;
    let phc_pt = aead::decrypt(old_pepper, &ct, aad.as_bytes())?;
    let nonce = QryptonNonce::generate(rng)?;
    let rotated = aead::encrypt(new_pepper, nonce, phc_pt.as_slice(), aad.as_bytes())?;
    Ok(rotated.to_bytes())
}

fn main() -> Result<()> {
    let mut rng = QryptonRng::new()?;

    // =========================================================================
    // Part 1: Password-Protected Backup of a Qrypton Hybrid KEM Secret Seed
    // =========================================================================
    let (sk, pk) = kem::generate_keypair(&mut rng)?;
    let seed = sk.export_seed()?; // 96-byte Zeroizing seed

    let mut master_pw = Zeroizing::new(b"correct-horse-battery-staple-2026!".to_vec());
    let backup_blob = pbe_encrypt(&master_pw, seed.as_slice(), b"kem-key-backup", &mut rng)?;
    println!(
        "[PBE] Encrypted 96-byte Hybrid KEM seed with Argon2id (64 MiB) + Qrypton CMT-4 AEAD -> {} bytes",
        backup_blob.len()
    );

    // Correct password restores exact keypair
    let recovered = pbe_decrypt(&master_pw, &backup_blob, b"kem-key-backup")?;
    let seed_arr: &[u8; 96] = recovered.as_slice().try_into().map_err(|_| QryptonError::InvalidLength)?;
    let restored_sk = QryptonSecretKey::from_seed(seed_arr)?;
    assert_eq!(restored_sk.public_key(), &pk);
    println!("[PBE] Restored QryptonSecretKey matches original public key 100%!");

    // Wrong password -> AuthenticationFailed (CMT-4 + Poly1305)
    assert_eq!(
        pbe_decrypt(b"wrong-password", &backup_blob, b"kem-key-backup").err(),
        Some(QryptonError::AuthenticationFailed)
    );
    println!("[PBE defense] Wrong password rejected -> AuthenticationFailed");

    // Tampered Argon2id memory parameter in header -> AuthenticationFailed (AAD-bound!)
    let mut downgraded = backup_blob.clone();
    downgraded[4..8].copy_from_slice(&16_384u32.to_be_bytes());
    assert_eq!(
        pbe_decrypt(&master_pw, &downgraded, b"kem-key-backup").err(),
        Some(QryptonError::AuthenticationFailed)
    );
    println!("[PBE defense] Argon2id parameter downgrade rejected -> AuthenticationFailed");

    // Wrong AAD context -> AuthenticationFailed (cross-purpose blob replay defense)
    assert_eq!(
        pbe_decrypt(&master_pw, &backup_blob, b"different-vault-context").err(),
        Some(QryptonError::AuthenticationFailed)
    );
    println!("[PBE defense] Cross-context blob substitution rejected -> AuthenticationFailed");
    master_pw.zeroize();

    // =========================================================================
    // Part 2: Database Password Storage (Argon2id + Qrypton Server Pepper)
    // =========================================================================
    let pepper_v1 = QryptonAeadKey::generate(&mut rng)?; // Stored in HSM / KMS, never in DB
    let db_blob = store_user_password(&pepper_v1, "usr_019283", b"UserS3cur3P@ss!", &mut rng)?;
    println!(
        "[Auth DB] Stored Argon2id+Qrypton peppered hash for usr_019283 ({} bytes)",
        db_blob.len()
    );

    assert!(verify_user_password(&pepper_v1, "usr_019283", b"UserS3cur3P@ss!", &db_blob)?);
    assert!(!verify_user_password(&pepper_v1, "usr_019283", b"WrongP@ss!", &db_blob)?);
    println!("[Auth DB] Correct password accepted, wrong password rejected!");

    // Cross-user hash swap attack: copy usr_019283's DB hash into usr_attacker -> blocked by AAD!
    assert_eq!(
        verify_user_password(&pepper_v1, "usr_attacker", b"UserS3cur3P@ss!", &db_blob).err(),
        Some(QryptonError::AuthenticationFailed)
    );
    println!("[Auth DB defense] Cross-user DB hash swap rejected -> AuthenticationFailed");

    // Seamless offline pepper rotation (pepper_v1 -> pepper_v2) without knowing user's password!
    let pepper_v2 = QryptonAeadKey::generate(&mut rng)?;
    let rotated_blob = rotate_pepper_key(&pepper_v1, &pepper_v2, "usr_019283", &db_blob, &mut rng)?;
    assert!(verify_user_password(&pepper_v2, "usr_019283", b"UserS3cur3P@ss!", &rotated_blob)?);
    assert_eq!(
        verify_user_password(&pepper_v1, "usr_019283", b"UserS3cur3P@ss!", &rotated_blob).err(),
        Some(QryptonError::AuthenticationFailed)
    );
    println!("[Auth DB] Offline pepper rotation (v1 -> v2) succeeded; old pepper key rejected!");
    Ok(())
}
