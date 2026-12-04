use qrypton::{QryptonRng, Result, kem, open_authenticated, seal_authenticated, sig};
use std::time::Instant;
fn main() -> Result<()> {
    let iters: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(100);
    let mut rng = QryptonRng::new()?;
    let (bob_sk, bob_pk) = kem::generate_keypair(&mut rng)?;
    let (alice_sk, alice_vk) = sig::generate_keypair(&mut rng)?;
    let msg = vec![0x42u8; 1024];
    let aad = b"polyglot-bench";
    for i in -10isize..(iters as isize) {
        let t0 = Instant::now();
        let env = seal_authenticated(&alice_sk, &bob_pk, &msg, aad, &mut rng)?;
        let pt = open_authenticated(&alice_vk, &bob_sk, &env, aad)?;
        assert_eq!(pt.len(), msg.len());
        let dt = t0.elapsed().as_nanos() as f64 / 1_000.0;
        if i >= 0 { println!("{dt:.2}"); }
    }
    Ok(())
}
