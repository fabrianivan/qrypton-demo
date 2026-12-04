# qrypton-demo

Comprehensive security verification, offensive red-team attack simulations, multi-core scaling benchmarks, constant-time side-channel telemetry, wire-format analysis, and **10-language FFI benchmarks** built directly against [**code-alchemica/qrypton**](https://github.com/code-alchemica/qrypton) ([`v0.1.0`](https://github.com/code-alchemica/qrypton/releases/tag/v0.1.0)).

> Every chart, individual data point (*titik-titik* raw sample distributions), percentile (`min / p50 / p95 / p99 / mean`), throughput curve, and attack response below was captured live from `code-alchemica/qrypton` tag `v0.1.0` (`37e64492`) and its SHA-256-verified release archive `qrypton-0.1.0-aarch64-apple-darwin.tar.gz`. Full raw JSON telemetry is preserved in [`results/benchmarks.json`](results/benchmarks.json) and [`results/polyglot.json`](results/polyglot.json).

---

## Executive Highlights (Apple M1 Pro, Release Fat-LTO)

| Metric | Measured Result |
| :--- | :--- |
| **Peak Single-Core CMT-4 AEAD Throughput** | **751.4 MiB/s** encrypt (256 KiB) / **599.1 MiB/s** decrypt |
| **Peak 8-Core Parallel CMT-4 AEAD Throughput** | **2.20 GiB/s** aggregate (64 KiB blocks, **4.51x** speedup) |
| **Forward-Secure STREAM (64–256 KiB chunks)** | **633.1 MiB/s** encrypt / **513.7 MiB/s** decrypt (0.127% overhead at 16 MiB) |
| **Hybrid KEM (X25519 + ML-KEM-1024)** | **84.8 µs** KeyGen · **152.6 µs** Encaps · **146.4 µs** Decaps (**21,671 encaps/s** on 8T) |
| **IND-CCA2 Side-Channel Symmetry (1,000 samples)** | Valid **151.33 µs** vs Implicit Reject **151.38 µs** (**1.000x** ratio!) |
| **Hybrid Signatures (Ed25519 + ML-DSA-87)** | **182.2 µs** Verify (5,489 ops/s) · **343.0 µs** Sign (det.) · **1.005x** AND symmetry |
| **PQ Double Ratchet (`QryptonSession`)** | **10.6 µs** symmetric msg (**94,118 msg/s**) · **429.3 µs** full PQ KEM ratchet step |
| **10-Language FFI Parity (Suite `0x0002`, 1 KiB)** | All 10 languages (**Rust, C11, C++20, Swift 6, Node.js, Java, C#, Go, Python 3, Ruby**) **PASS** |
| **Security & Attack Verification** | **16/16** automated conformance/stress tests + **12/12** live red-team attacks **BLOCKED** |

---

## Quick Start

```bash
make test            # 16 comprehensive security, concurrency, entropy, timing & zeroization tests
make examples        # All 6 interactive examples (incl. Argon2id password security & 12-vector attack simulator)
make wire            # Exact key, signature, and envelope framing overhead breakdown
make bench           # Human-readable Rust release benchmark tables
make bench-json      # Full JSON telemetry + raw sample points + 1..8T scaling + side-channel A/B
make polyglot-bench  # Downloads & SHA-256 verifies v0.1.0 dylib, benchmarks all 10 languages
make charts          # Re-runs telemetry and regenerates all 6 high-DPI charts in charts/
```

---

## Benchmark Environment

| Parameter | Value |
| :--- | :--- |
| **Library Release** | [`code-alchemica/qrypton` `v0.1.0`](https://github.com/code-alchemica/qrypton/releases/tag/v0.1.0) (`37e64492`, features: `slh-dsa,hardening`) |
| **CPU / RAM** | Apple M1 Pro (8 cores, ARM64), 16 GiB RAM |
| **OS** | macOS (`aarch64-apple-darwin`) |
| **Rust Compiler** | `rustc 1.99.1` (`opt-level = 3`, `lto = "fat"`, `codegen-units = 1`, `overflow-checks = true`) |
| **Polyglot Runtimes** | Apple Clang 21.0 (C11/C++20), Swift 6.4.2, Node.js v26.13, JDK 27, .NET 10.0, Go 1.27.4, Python 3.15, Ruby 2.6 |

---

## 1. Full Primitive & Protocol Latency Distribution (Individual Sample Dots + p50/p95/p99)

Every translucent dot (*titik-titik*) represents an actual measured iteration in microseconds (log scale), overlaid with white **p50** median diamonds, amber **p95** markers, and rose **p99** tail bounds:

![Primitive Latency Scatter Distribution](charts/02_primitive_latency_dots.png)

| Operation | Category | Iters | Min | p50 | p95 | p99 | Mean | Throughput |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| CMT-4 AEAD Decrypt (1 KiB) | AEAD | 500 | 2.8 µs | **2.8 µs** | 3.0 µs | 3.2 µs | 2.9 µs | **352,858 ops/s** |
| CMT-4 AEAD Encrypt (1 KiB) | AEAD | 500 | 3.8 µs | **4.0 µs** | 4.3 µs | 10.2 µs | 4.1 µs | **252,653 ops/s** |
| PQ Ratchet Sym Msg (1 KiB) | Ratchet | 400 | 10.5 µs | **10.6 µs** | 11.0 µs | 11.6 µs | 10.8 µs | **94,118 ops/s** |
| Hybrid KEM KeyGen | KEM | 300 | 83.8 µs | **84.8 µs** | 98.8 µs | 122.7 µs | 87.0 µs | 11,799 ops/s |
| Hybrid KEM Decapsulate | KEM | 300 | 144.5 µs | **146.4 µs** | 160.4 µs | 198.2 µs | 148.9 µs | 6,830 ops/s |
| Hybrid KEM Encapsulate | KEM | 300 | 151.7 µs | **152.6 µs** | 173.3 µs | 196.7 µs | 155.5 µs | 6,552 ops/s |
| Envelope Open Anon (1 KiB) | Envelope | 250 | 153.8 µs | **155.8 µs** | 172.1 µs | 188.5 µs | 157.1 µs | 6,421 ops/s |
| Envelope Seal Anon (1 KiB) | Envelope | 250 | 162.1 µs | **167.5 µs** | 217.7 µs | 349.0 µs | 176.2 µs | 5,970 ops/s |
| Hybrid Sig Verify (Strict AND) | Signature | 250 | 181.2 µs | **182.2 µs** | 208.1 µs | 228.9 µs | 185.4 µs | 5,489 ops/s |
| Hybrid Sig Sign (det.) | Signature | 250 | 331.7 µs | **343.0 µs** | 397.7 µs | 447.4 µs | 350.2 µs | 2,915 ops/s |
| Envelope Open Auth (1 KiB) | Envelope | 250 | 339.1 µs | **350.0 µs** | 414.1 µs | 575.6 µs | 361.2 µs | 2,857 ops/s |
| Hybrid Sig KeyGen | Signature | 250 | 356.1 µs | **361.5 µs** | 407.2 µs | 426.5 µs | 367.3 µs | 2,766 ops/s |
| PQ Ratchet KEM Step (1 KiB) | Ratchet | 200 | 413.7 µs | **429.3 µs** | 710.8 µs | 1.06 ms | 468.8 µs | 2,329 ops/s |
| Hybrid Sig Sign (hedged) | Signature | 250 | 339.7 µs | **1.04 ms** | 3.78 ms | 17.47 ms | 1.62 ms | 958 ops/s |
| Envelope Seal Auth (1 KiB) | Envelope | 250 | 506.8 µs | **1.49 ms** | 13.89 ms | 31.91 ms | 3.73 ms | 672 ops/s |
| PQ Ratchet Handshake | Ratchet | 150 | 824.1 µs | **1.57 ms** | 6.60 ms | 101.30 ms | 4.24 ms | 638 ops/s |
| SLH-DSA-256f Verify (FIPS 205) | Root-of-Trust | 80 | 1.65 ms | **1.70 ms** | 2.60 ms | 6.66 ms | 1.82 ms | 589 ops/s |
| SLH-DSA-256s Verify (FIPS 205) | Root-of-Trust | 80 | 859.5 µs | **2.32 ms** | 20.49 ms | 47.07 ms | 4.69 ms | 432 ops/s |
| SLH-DSA-256f KeyGen (FIPS 205) | Root-of-Trust | 30 | 3.15 ms | **3.25 ms** | 3.87 ms | 5.65 ms | 3.38 ms | 307 ops/s |
| SLH-DSA-256f Sign (FIPS 205) | Root-of-Trust | 12 | 69.45 ms | **89.76 ms** | 278.75 ms | 278.75 ms | 110.63 ms | 11 ops/s |

*(Note: ML-DSA-87 hedged rejection sampling naturally exhibits a geometric right tail visible in the purple/gold scatter dots above; deterministic signing eliminates sampling variance where fault-attack hedging is not needed.)*

---

## 2. Key-Committing AEAD & STREAM Scaling Curves (`64 B` -> `16 MiB`) + Chunk-Size Tuning

![AEAD & STREAM Throughput Scaling and Chunk Size Sweep](charts/01_aead_stream_scaling.png)

### A. 11-Point Payload Scaling Curve

| Payload Size | CMT-4 AEAD Encrypt | CMT-4 AEAD Decrypt | STREAM Encrypt (64 KiB) | STREAM Decrypt (64 KiB) |
| ---: | ---: | ---: | ---: | ---: |
| 64 B | 20.6 MiB/s (3.0 µs) | 40.7 MiB/s (1.5 µs) | 1.1 MiB/s | 9.5 MiB/s |
| 256 B | 70.6 MiB/s (3.5 µs) | 114.9 MiB/s (2.1 µs) | 4.4 MiB/s | 34.5 MiB/s |
| 1 KiB | 239.1 MiB/s (4.1 µs) | 334.8 MiB/s (2.9 µs) | 17.5 MiB/s | 122.7 MiB/s |
| 4 KiB | 475.9 MiB/s (8.2 µs) | 490.9 MiB/s (8.0 µs) | 66.2 MiB/s | 299.5 MiB/s |
| 16 KiB | 651.0 MiB/s (24.0 µs) | 558.0 MiB/s (28.0 µs) | 181.9 MiB/s | 463.5 MiB/s |
| 64 KiB | **730.6 MiB/s** (85.5 µs) | **598.6 MiB/s** (104.4 µs) | 427.0 MiB/s | **535.7 MiB/s** |
| 256 KiB | **751.4 MiB/s** (332.7 µs) | **599.1 MiB/s** (417.3 µs) | 562.1 MiB/s | 460.7 MiB/s |
| 512 KiB | 511.5 MiB/s (977.5 µs) | 380.7 MiB/s (1.31 ms) | 473.1 MiB/s | 441.5 MiB/s |
| 1 MiB | 438.0 MiB/s (2.28 ms) | 423.2 MiB/s (2.36 ms) | 368.8 MiB/s | 295.0 MiB/s |
| 4 MiB | 611.8 MiB/s (6.54 ms) | 526.1 MiB/s (7.60 ms) | 579.5 MiB/s | 511.4 MiB/s |
| 16 MiB | **714.6 MiB/s** (22.39 ms) | 483.6 MiB/s (33.09 ms) | **600.9 MiB/s** | 464.0 MiB/s |

### B. STREAM Chunk-Size Sweep (8 MiB Payload)

| Chunk Size | STREAM Encrypt | STREAM Decrypt | Total Framing Overhead |
| ---: | ---: | ---: | ---: |
| 4 KiB | 388.6 MiB/s (20.59 ms) | 353.2 MiB/s (22.65 ms) | 157,735 B (1.88%) |
| 16 KiB | 544.6 MiB/s (14.69 ms) | 488.7 MiB/s (16.37 ms) | 39,463 B (0.47%) |
| **64 KiB *(default)*** | **608.0 MiB/s** (13.16 ms) | **513.7 MiB/s** (15.57 ms) | **9,895 B (0.118%)** |
| 256 KiB | **633.1 MiB/s** (12.64 ms) | 471.2 MiB/s (16.98 ms) | 2,503 B (0.030%) |
| 1 MiB | 459.6 MiB/s (17.41 ms) | 377.6 MiB/s (21.19 ms) | 655 B (0.008%) |

---

## 3. Multi-Core Parallel Scaling (`1 -> 8` OS Threads)

Each thread runs an independent lock-free `QryptonRng` instance with zero shared mutex contention:

![Multi-Core Scaling 1 to 8 Threads](charts/03_multicore_scaling.png)

| Threads | Hybrid KEM Encapsulate | Signcrypted OpenAuth (1 KiB) | CMT-4 AEAD Encrypt (64 KiB) |
| ---: | ---: | ---: | ---: |
| 1T | 5,385 ops/s | 1,882 ops/s | 0.49 GiB/s |
| 2T | 11,428 ops/s (2.12x) | 4,079 ops/s (2.17x) | 1.26 GiB/s (2.57x) |
| 4T | 18,965 ops/s (3.52x) | 3,196 ops/s (1.70x) | 1.62 GiB/s (3.31x) |
| 6T | 17,674 ops/s (3.28x) | 8,687 ops/s (4.62x) | 2.11 GiB/s (4.31x) |
| **8T** | **21,671 ops/s (4.02x)** | **8,774 ops/s (4.66x)** | **2.20 GiB/s (4.51x)** |

*(Apple M1 Pro consists of 6 Performance cores + 2 Efficiency cores; speedup scales cleanly up to ~4.7x across mixed P+E cores.)*

---

## 4. All 10 Languages FFI Benchmark (`make polyglot-bench`)

Every language executes a complete **Suite `0x0002` Signcrypted Roundtrip (`seal_authenticated` + `open_authenticated`, 1 KiB payload, 100 iterations)** against the official SHA-256-verified `v0.1.0` `libqrypton_ffi.dylib` release, plotting every single sample dot (*titik-titik*) alongside `p50` diamonds and `p95` tails:

![10-Language FFI Benchmark with Sample Dots](charts/04_polyglot_10_languages.png)

| Language | Binding Mechanism | p50 | p95 | p99 | Mean | Throughput | Status |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | :---: |
| **C# / .NET 10** | P/Invoke (`libqrypton_ffi`) | 1,483.8 µs | 3,547.2 µs | 4,118.7 µs | 1,710.5 µs | **674 ops/s** | **PASS** |
| **Rust** *(baseline)* | Native crate (`forbid(unsafe_code)`) | 1,642.6 µs | 3,956.8 µs | 8,042.4 µs | 1,971.3 µs | **609 ops/s** | **PASS** |
| **C++20** | Header-only RAII (`qrypton.hpp`) | 1,680.6 µs | 4,491.2 µs | 6,451.3 µs | 2,051.5 µs | **595 ops/s** | **PASS** |
| **Ruby** | Stdlib `Fiddle` (`libqrypton_ffi`) | 1,739.0 µs | 4,836.0 µs | 6,472.0 µs | 2,196.7 µs | **575 ops/s** | **PASS** |
| **Python 3** | Stdlib `ctypes` (`libqrypton_ffi`) | 1,781.2 µs | 4,326.5 µs | 7,607.5 µs | 2,132.5 µs | **561 ops/s** | **PASS** |
| **Swift 6** | Direct C modulemap (`CQrypton`) | 1,782.1 µs | 3,919.4 µs | 7,981.9 µs | 2,112.5 µs | **561 ops/s** | **PASS** |
| **Node.js / TS** | Native N-API addon (`libqrypton_ffi`) | 1,836.0 µs | 4,644.0 µs | 6,437.0 µs | 2,116.9 µs | **545 ops/s** | **PASS** |
| **Go** | `cgo` (`libqrypton_ffi`) | 1,846.0 µs | 5,127.8 µs | 8,710.2 µs | 2,230.9 µs | **542 ops/s** | **PASS** |
| **Java (JDK 27)** | JNI C bridge (`libqrypton_ffi`) | 1,862.2 µs | 4,906.8 µs | 8,019.0 µs | 2,271.6 µs | **537 ops/s** | **PASS** |
| **C11** | Direct C ABI (`libqrypton_ffi`) | 2,187.0 µs | 5,246.0 µs | 7,740.0 µs | 2,563.0 µs | **457 ops/s** | **PASS** |

*(Variance between languages on 100 iterations is dominated by ML-DSA-87's randomized rejection-sampling loop rather than FFI boundary overhead, which is `< 2 µs` across all runtimes.)*

---

## 5. Constant-Time & Side-Channel Interleaved Timing Telemetry (A/B/B/A Protocol)

Interleaved scatter dot plots (*titik-titik* per iteration) and overlaid histograms testing for timing side-channels:

![Constant-Time and Side-Channel Interleaved Timing Distribution](charts/05_sidechannel_timing_distribution.png)

| Timing Experiment | Class A p50 | Class B p50 | Median Ratio | Welch's $t$ | Audit Finding |
| :--- | ---: | ---: | ---: | ---: | :--- |
| **ML-KEM-1024 IND-CCA2 Decapsulation** (`Valid CT` vs `Implicit Reject CT`, 1,000 samples) | 151.33 µs | 151.38 µs | **1.000x** | -2.31 | **Indistinguishable** — FIPS 203 constant-time implicit rejection verified to 0.05 µs. |
| **Hybrid Sig Non-Short-Circuit AND** (`Bad Ed25519` vs `Bad ML-DSA-87`, 500 samples) | 193.83 µs | 192.96 µs | **1.005x** | +0.74 | **Indistinguishable** — Both algorithms execute unconditionally; zero oracle leakage. |
| **CMT-4 AEAD Rejection Path** (`Bad Commit Tag` vs `Bad Poly1305 Tag`, 1,000 samples) | 2.96 µs | 2.42 µs | 1.224x | -0.71 | **Actionable v0.2.0 observation**: `chacha20poly1305::decrypt_in_place` skips the 1 KiB ChaCha20 XOR loop on Poly1305 failure (~0.54 µs faster than valid-Poly1305 + bad-commit-tag, which still wipes plaintext via `zeroize`). Binding `wire_commit_tag` into `bound_aad` will eliminate even this sub-microsecond branch in `v0.2.0`. |

---

## 6. Wire Format & Post-Quantum Overhead Telemetry (`make wire`)

![Wire Overhead Curve and Artifact Sizes](charts/06_wire_overhead_curve.png)

| Plaintext Size | Suite `0x0001` Anon | Suite `0x0002` Signcrypted | Suite `0x0003` STREAM (64 KiB) |
| ---: | ---: | ---: | ---: |
| 64 B | 1,751 B (+2,635.9%) | 6,442 B (+9,965.6%) | 1,787 B (+2,692.2%) |
| 4 KiB | 5,783 B (+41.2%) | 10,474 B (+155.7%) | 5,819 B (+42.1%) |
| 64 KiB | 67,223 B (+2.57%) | 71,914 B (+9.73%) | 67,259 B (+2.63%) |
| 1 MiB | 1,050,263 B (+0.161%) | 1,054,954 B (+0.608%) | 1,051,454 B (+0.274%) |
| 16 MiB | 16,778,903 B (**+0.010%**) | 16,783,594 B (**+0.038%**) | 16,798,510 B (**+0.127%**) |

---

## 7. Automated Security & Conformance Test Suite (`16/16` Tests + `12/12` Attack Vectors)

### A. Integration, Concurrency, Entropy & Hardening Suite ([`tests/demo_tests.rs`](tests/demo_tests.rs) — `16/16 PASS`)

| # | Test Name | Verification Scope | Result |
| ---: | :--- | :--- | :---: |
| 1 | `test_01_payload_boundary_matrix_all_modes` | 15 payload edge sizes (`0 B` .. `256 KiB`) across CMT-4 AEAD, Suite `0x0001`, Suite `0x0002` | **PASS** |
| 2 | `test_02_stream_chunk_boundaries_and_varied_chunk_sizes` | 24 STREAM `(chunk_size, payload_len)` boundary combinations (`1 KiB` .. `64 KiB` chunks) | **PASS** |
| 3 | `test_03_header_oom_dos_and_every_header_byte_tamper` | Mutates all 15 header bytes × 3 bitmasks + `u64::MAX` & `MAX_ENVELOPE_PAYLOAD+1` OOM-DoS check | **PASS** |
| 4 | `test_04_exhaustive_bitflip_sweep_anonymous_and_signcrypted` | 160-point 1-bit flip sweep across every wire region + truncation & trailing byte padding | **PASS** |
| 5 | `test_05_ind_cca2_implicit_rejection_across_32_random_corruptions` | 32 distinct ML-KEM CT corruptions verify deterministic, error-free implicit rejection | **PASS** |
| 6 | `test_06_hybrid_signature_strict_and_and_oracle_opacity` | Cross-spliced Ed25519 / ML-DSA halves, wrong VK, and `> 255 B` context rejection | **PASS** |
| 7 | `test_07_cmt4_key_commitment_and_cross_key_isolation` | 8×8 pairwise cross-key & CMT-4 commitment tag uniqueness matrix (56 negative checks) | **PASS** |
| 8 | `test_08_canonical_x25519_low_order_and_mlkem_modulus_rejection` | All 5 low-order Curve25519 points, `u = p`, high-bit-set, and ML-KEM coeff `>= 3329` | **PASS** |
| 9 | `test_09_pq_double_ratchet_100_messages_and_20_kem_epochs_under_attack` | 100 symmetric messages + 20 alternating PQ KEM epochs with injected replays & forged ratchets | **PASS** |
| 10 | `test_10_multithreaded_8_core_concurrency_stress` | 8 concurrent threads × 15 full signcrypted cycles (120 parallel E2E operations) | **PASS** |
| 11 | `test_11_csprng_1mib_shannon_entropy_and_chi_square_uniformity` | 1 MiB CSPRNG statistical audit: Shannon entropy `> 7.999 bits/byte` + Pearson $\chi^2$ uniformity | **PASS** |
| 12 | `test_12_seed_determinism_and_domain_separation` | Deterministic 96 B KEM / 64 B Sig seed recovery + cross-suite `0x0001 -> 0x0002` rejection | **PASS** |
| 13 | `test_13_slh_dsa_256f_and_256s_root_of_trust_and_tamper` | FIPS 205 SLH-DSA-SHAKE-256f & 256s roundtrip + message & context tamper rejection | **PASS** |
| 14 | `test_14_stream_reordering_duplication_and_fake_final_rejection` | STREAM chunk reorder, duplicate replay, spoofed `is_final` flag, and 150 KB stream roundtrip | **PASS** |
| 15 | `test_15_zeroization_locked_memory_and_process_hardening` | Compile-time `ZeroizeOnDrop`, `RLIMIT_CORE=0`, `mlock` `LockedSecret`, volatile post-drop read | **PASS** |
| 16 | `test_16_timing_equivalence_sanity_ind_cca2_and_cmt4` | 200-sample IND-CCA2 timing symmetry gate (`0.75x .. 1.35x`) | **PASS** |

### B. 12-Vector Red-Team Attack Simulator ([`examples/05_attack_simulator.rs`](examples/05_attack_simulator.rs) — `12/12 BLOCKED`)

| # | Attack Vector | Qrypton Response | Status |
| ---: | :--- | :--- | :---: |
| 1 | Protocol Version Downgrade (`0x01 -> 0x00`) | `qrypton: unsupported protocol version` | **BLOCKED** |
| 2 | Cipher Suite Downgrade (`0x0002 -> 0x0001`) | `qrypton: authentication failed` | **BLOCKED** |
| 3 | 1-Bit Ciphertext Flip (Verify-then-Decrypt) | `qrypton: signature verification failed` | **BLOCKED** |
| 4 | Ed25519-Only Signature Tamper (Strict AND) | `qrypton: signature verification failed` | **BLOCKED** |
| 5 | ML-DSA-87-Only Signature Tamper (No Oracle) | `qrypton: signature verification failed` | **BLOCKED** |
| 6 | IND-CCA2 ML-KEM Oracle Probe | `Implicit Rejection (Det. PR)` | **BLOCKED** |
| 7 | Invisible Salamanders (Multi-Key CMT-4) | `qrypton: authentication failed` | **BLOCKED** |
| 8 | Surreptitious Forwarding (`Bob -> Carol`) | `qrypton: signature verification failed` | **BLOCKED** |
| 9 | Curve25519 Small-Order Point Injection | `qrypton: invalid encoding` | **BLOCKED** |
| 10 | Non-Canonical ML-KEM Coeff (`>= 3329`) | `qrypton: invalid encoding` | **BLOCKED** |
| 11 | STREAM Reordering + Truncation Attack | `authentication failed` / `invalid state` | **BLOCKED** |
| 12 | PQ Ratchet Replay + Atomic State Defense | `qrypton: authentication failed` | **BLOCKED** |

---

## 8. Included Runnable Examples (`make examples`)

- [`examples/01_zero_trust_vault.rs`](examples/01_zero_trust_vault.rs) — Authenticated secret vault (Suite `0x0002`), `RLIMIT_CORE=0`, redacted `Debug`, `"QRYP"` header telemetry
- [`examples/02_pq_double_ratchet_chat.rs`](examples/02_pq_double_ratchet_chat.rs) — Post-quantum Double Ratchet messenger (PFS + PCS + replay & forged-ratchet atomic defense)
- [`examples/03_encrypted_streaming_backup.rs`](examples/03_encrypted_streaming_backup.rs) — 4 MiB STREAM encrypted backup (**515.6 MiB/s**, 0.157% overhead) + truncation & trailing-byte defense
- [`examples/04_firmware_root_of_trust.rs`](examples/04_firmware_root_of_trust.rs) — FIPS 205 SLH-DSA-SHAKE-256f & 256s stateless hash-based Root of Trust signing
- [`examples/05_attack_simulator.rs`](examples/05_attack_simulator.rs) — Interactive 12-vector red-team offensive security suite
- [`examples/06_password_vault_and_auth.rs`](examples/06_password_vault_and_auth.rs) — Zero-Trust Password Security: **Argon2id (64 MiB) + Qrypton CMT-4 AEAD** Password-Based Encryption (with KDF-downgrade & cross-context AAD defense) + **Database Password Auth with Qrypton Server Pepper-at-Rest** (user-bound AAD & seamless offline pepper rotation)

---

## License

Dual-licensed under **[Apache-2.0](LICENSE-APACHE)** or **[MIT](LICENSE-MIT)**, matching [`code-alchemica/qrypton`](https://github.com/code-alchemica/qrypton).
