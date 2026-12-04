use qrypton::aead::{self, DEFAULT_CHUNK_SIZE};
use qrypton::kem;
use qrypton::ratchet::QryptonSession;
use qrypton::sig;
use qrypton::sig::root::SlhDsa256fSigningKey;
use qrypton::types::{QryptonAeadKey, QryptonNonce};
use qrypton::{
    QryptonError, QryptonRng, Result, open, open_authenticated, open_stream, seal,
    seal_authenticated, seal_stream,
};
use std::io::Cursor;
use zeroize::Zeroize;

#[test]
fn end_to_end_vault_stream_ratchet_and_root_of_trust() -> Result<()> {
    let mut rng = QryptonRng::new()?;
    let (bob_sk, bob_pk) = kem::generate_keypair(&mut rng)?;
    let (alice_sk, alice_vk) = sig::generate_keypair(&mut rng)?;
    let payload = b"qrypton-demo end-to-end test vector";
    let aad = b"demo-suite";

    // Anonymous & Signcrypted envelopes
    let anon = seal(&bob_pk, payload, aad, &mut rng)?;
    assert_eq!(open(&bob_sk, &anon, aad)?.as_slice(), payload);

    let auth = seal_authenticated(&alice_sk, &bob_pk, payload, aad, &mut rng)?;
    assert_eq!(open_authenticated(&alice_vk, &bob_sk, &auth, aad)?.as_slice(), payload);

    // STREAM
    let big = vec![0x77u8; 200_000];
    let mut enc = Vec::new();
    seal_stream(&bob_pk, aad, DEFAULT_CHUNK_SIZE, &mut rng, &mut Cursor::new(&big), &mut enc)?;
    let mut dec = Vec::new();
    open_stream(&bob_sk, aad, &mut Cursor::new(&enc), &mut dec)?;
    assert_eq!(dec, big);

    // PQ Double Ratchet
    let (pending, init) = QryptonSession::initiate(&bob_pk, aad, &mut rng)?;
    let (mut bob, resp) = QryptonSession::respond(&bob_sk, &init, aad, &mut rng)?;
    let mut alice = pending.finish(&resp)?;
    let r = alice.ratchet_send(payload, aad, &mut rng)?;
    assert_eq!(bob.decrypt_message(&r, aad)?.as_slice(), payload);
    assert_eq!(bob.epoch(), 1);

    // SLH-DSA Root of Trust
    let root_sk = SlhDsa256fSigningKey::generate(&mut rng)?;
    let root_sig = root_sk.sign(payload, b"root", &mut rng)?;
    root_sk.verifying_key().verify(payload, b"root", &root_sig)?;

    // Key-committing AEAD + explicit zeroize
    let mut k = QryptonAeadKey::generate(&mut rng)?;
    let n = QryptonNonce::generate(&mut rng)?;
    let ct = aead::encrypt(&k, n, payload, aad)?;
    assert_eq!(aead::decrypt(&k, &ct, aad)?.as_slice(), payload);
    k.zeroize();
    assert_eq!(k.as_bytes(), &[0u8; 32]);
    assert_eq!(aead::decrypt(&k, &ct, aad).err(), Some(QryptonError::AuthenticationFailed));
    Ok(())
}
