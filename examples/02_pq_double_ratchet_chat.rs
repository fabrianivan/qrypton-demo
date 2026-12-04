//! Example 02: Zero-Trust Post-Quantum Double Ratchet Messenger (PFS + PCS)
//!
//! Demonstrates an ephemeral-ephemeral hybrid handshake, per-message symmetric ratcheting
//! (forward secrecy), on-demand X25519 + ML-KEM-1024 KEM ratcheting (post-compromise security),
//! and live replay + forged-ratchet defense without desynchronizing session state.

use qrypton::{
    HandshakeInit, HandshakeResponse, QryptonError, QryptonRng, QryptonSession, Result, kem,
};
use qrypton_demo::hex_prefix;

fn main() -> Result<()> {
    let mut rng = QryptonRng::new()?;
    let (bob_static_sk, bob_static_pk) = kem::generate_keypair(&mut rng)?;
    let ctx = b"qrypton-mesh-chat-v1";

    // 1. Ephemeral-ephemeral + ephemeral-static hybrid handshake.
    let (pending_alice, hs_init) = QryptonSession::initiate(&bob_static_pk, ctx, &mut rng)?;
    let init_wire = hs_init.to_bytes();
    let (mut bob, hs_resp) = QryptonSession::respond(
        &bob_static_sk,
        &HandshakeInit::from_bytes(&init_wire)?,
        ctx,
        &mut rng,
    )?;
    let resp_wire = hs_resp.to_bytes();
    let mut alice = pending_alice.finish(&HandshakeResponse::from_bytes(&resp_wire)?)?;

    assert_eq!(alice.session_id(), bob.session_id());
    println!(
        "[handshake] established session_id={}.. (init={} B, resp={} B)",
        hex_prefix(alice.session_id(), 8),
        init_wire.len(),
        resp_wire.len()
    );

    // 2. Per-message symmetric ratchet (PFS).
    let w0 = alice.encrypt_message(b"Deploying cluster key rotation now.", b"ch:ops")?;
    let p0 = bob.decrypt_message(&w0, b"ch:ops")?;
    println!("[epoch 0 | msg 0] Alice -> Bob: {:?}", String::from_utf8_lossy(p0.as_slice()));

    // Live replay attack test.
    let replay = bob.decrypt_message(&w0, b"ch:ops");
    assert_eq!(replay.err(), Some(QryptonError::AuthenticationFailed));
    println!("[defense] Replay of msg 0 rejected -> AuthenticationFailed (session intact)");

    // 3. PQ KEM Ratchet Step (Post-Compromise Security: rotates X25519 + ML-KEM-1024 keys).
    let w_rat1 = bob.ratchet_send(b"Ack. Rotated ephemeral PQ keys (epoch 1).", b"ch:ops", &mut rng)?;

    // Inject a forged/corrupted ratchet frame first to prove atomic rollback.
    let mut forged = w_rat1.clone();
    if let Some(last) = forged.last_mut() {
        *last ^= 0x40;
    }
    assert_eq!(
        alice.decrypt_message(&forged, b"ch:ops").err(),
        Some(QryptonError::AuthenticationFailed)
    );
    println!("[defense] Forged ratchet frame rejected atomically (epoch stayed {})", alice.epoch());

    // Authentic ratchet frame still succeeds cleanly!
    let p_rat1 = alice.decrypt_message(&w_rat1, b"ch:ops")?;
    println!(
        "[epoch {} | PQ KEM ratchet] Bob -> Alice: {:?} (wire={} B)",
        alice.epoch(),
        String::from_utf8_lossy(p_rat1.as_slice()),
        w_rat1.len()
    );

    // 4. Reverse PQ KEM ratchet back from Alice -> Bob (epoch 2).
    let w_rat2 = alice.ratchet_send(b"Confirmed epoch 2!", b"ch:ops", &mut rng)?;
    let p_rat2 = bob.decrypt_message(&w_rat2, b"ch:ops")?;
    println!(
        "[epoch {} | PQ KEM ratchet] Alice -> Bob: {:?}",
        bob.epoch(),
        String::from_utf8_lossy(p_rat2.as_slice())
    );
    Ok(())
}
