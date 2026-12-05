# qrypton-demo

Comprehensive security verification, **16-vector** offensive red-team attack simulations, multi-core scaling benchmarks, constant-time side-channel telemetry, wire-format analysis, and **10-language FFI benchmarks** built directly against [**code-alchemica/qrypton**](https://github.com/code-alchemica/qrypton) (`main` @ [`c03722c`](https://github.com/code-alchemica/qrypton/commit/c03722cb), post-PR #4/#5/#6 hardening).

> Every chart, individual data point (*titik-titik* raw sample distributions), percentile (`min / p50 / p95 / p99 / mean`), throughput curve, and attack response below was captured live from `code-alchemica/qrypton` `main` (`c03722cb`) and its hardened 72-symbol C ABI `libqrypton_ffi.dylib`. Full raw JSON telemetry is preserved in [`results/benchmarks.json`](results/benchmarks.json) and [`results/polyglot.json`](results/polyglot.json).

---

## Executive Highlights (Apple M1 Pro, Release Fat-LTO, `c03722c`)

| Metric | Measured Result |
| :--- | :--- |
| **Peak Single-Core CMT-4 AEAD Throughput** | **706.3 MiB/s** encrypt (256 KiB) / **555.8 MiB/s** decrypt (512 KiB) |
| **Peak 8-Core Parallel CMT-4 AEAD Throughput** | **3.68 GiB/s** aggregate (64 KiB blocks, **5.88x** speedup) |
| **Forward-Secure STREAM (64–256 KiB chunks)** | **611.5 MiB/s** encrypt (4 MiB) / **517.9 MiB/s** decrypt (1 MiB) · **0.127%** overhead at 16 MiB |
| **Hybrid KEM (X25519 + ML-KEM-1024)** | **99.9 µs** KeyGen · **174.9 µs** Encaps · **160.7 µs** Decaps (**29,046 encaps/s** on 8T, **5.29x**) |
| **IND-CCA2 Side-Channel Symmetry (1,000 samples)** | Valid **159.29 µs** vs Implicit Reject **158.83 µs** (**0.997x** ratio, Welch's $t = +0.17$) |
| **Hybrid Signatures (Ed25519 + ML-DSA-87)** | **198.8 µs** Verify (5,029 ops/s) · **709.4 µs** Sign (hedged) · **14,743 open-auth/s** on 8T (**6.01x**) |
| **PQ Double Ratchet (`QryptonSession`)** | **12.2 µs** symmetric msg (**81,633 msg/s**) · **491.8 µs** PQ KEM ratchet · **888.0 µs** handshake |
| **10-Language FFI Parity (Suite `0x0002`, 1 KiB)** | All 10 languages (**Java, Go, Node.js, Swift 6, C++20, C11, Ruby, C#, Python 3, Rust**) **PASS** |
| **Upstream Core + FFI Test Suite (`c03722c`)** | **61/61 PASS** (22 unit + 7 NIST ACVP/RFC KATs + 24 core security + 8 C ABI FFI security) |
| **Demo Security & Attack Verification** | **21/21** automated conformance/security tests + **16/16** live red-team attacks **BLOCKED** |

---

## Quick Start

```bash
make test            # 21 comprehensive security, concurrency, entropy, timing & zeroization tests
make examples        # All 6 interactive examples (incl. Argon2id password security & 16-vector attack simulator)
make wire            # Exact key, signature, and envelope framing overhead breakdown
make bench           # Human-readable Rust release benchmark tables
make bench-json      # Full JSON telemetry + raw sample points + 1..8T scaling + side-channel A/B
make polyglot-bench  # Benchmarks all 10 languages against libqrypton_ffi (supports QRYPTON_SRC_DIR=/path/to/qrypton)
make charts          # Re-runs telemetry and regenerates all 6 high-DPI charts in charts/
```

---

## Benchmark Environment

| Parameter | Value |
| :--- | :--- |
| **Library Revision** | [`code-alchemica/qrypton` `main` @ `c03722c`](https://github.com/code-alchemica/qrypton/commit/c03722cb) (features: `slh-dsa,hardening`, MSRV `1.88`) |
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
| CMT-4 AEAD Decrypt (1 KiB) | AEAD | 500 | 3.2 µs | **3.3 µs** | 3.4 µs | 3.5 µs | 4.5 µs | **303,767 ops/s** |
| CMT-4 AEAD Encrypt (1 KiB) | AEAD | 500 | 4.5 µs | **4.6 µs** | 4.8 µs | 5.0 µs | 4.7 µs | **216,216 ops/s** |
| PQ Ratchet Sym Msg (1 KiB) | Ratchet | 400 | 12.1 µs | **12.2 µs** | 13.4 µs | 22.5 µs | 12.9 µs | **81,633 ops/s** |
| Hybrid KEM KeyGen | KEM | 300 | 91.6 µs | **99.9 µs** | 167.8 µs | 416.9 µs | 109.0 µs | 10,008 ops/s |
| Hybrid KEM Decapsulate | KEM | 300 | 157.6 µs | **160.7 µs** | 207.2 µs | 436.7 µs | 172.8 µs | 6,222 ops/s |
| Envelope Open Anon (1 KiB) | Envelope | 250 | 167.7 µs | **168.2 µs** | 217.1 µs | 472.2 µs | 181.6 µs | 5,944 ops/s |
| Hybrid KEM Encapsulate | KEM | 300 | 165.5 µs | **174.9 µs** | 250.9 µs | 546.2 µs | 186.7 µs | 5,717 ops/s |
| Envelope Seal Anon (1 KiB) | Envelope | 250 | 176.5 µs | **191.8 µs** | 218.1 µs | 649.2 µs | 202.9 µs | 5,213 ops/s |
| Hybrid Sig Verify (Strict AND) | Signature | 250 | 197.7 µs | **198.8 µs** | 235.0 µs | 399.9 µs | 211.6 µs | 5,029 ops/s |
| Envelope Open Auth (1 KiB) | Envelope | 250 | 369.8 µs | **386.3 µs** | 662.4 µs | 1.12 ms | 433.2 µs | 2,588 ops/s |
| Hybrid Sig KeyGen | Signature | 250 | 388.0 µs | **408.4 µs** | 535.8 µs | 766.4 µs | 424.4 µs | 2,449 ops/s |
| PQ Ratchet KEM Step (1 KiB) | Ratchet | 200 | 452.4 µs | **491.8 µs** | 645.0 µs | 1.00 ms | 501.2 µs | 2,033 ops/s |
| Hybrid Sig Sign (hedged) | Signature | 250 | 371.6 µs | **709.4 µs** | 2.96 ms | 4.76 ms | 1.16 ms | 1,410 ops/s |
| PQ Ratchet Handshake | Ratchet | 150 | 865.1 µs | **888.0 µs** | 1.11 ms | 1.34 ms | 924.7 µs | 1,126 ops/s |
| SLH-DSA-256s Verify (FIPS 205) | Root-of-Trust | 80 | 887.9 µs | **965.0 µs** | 1.52 ms | 1.79 ms | 990.8 µs | 1,036 ops/s |
| Envelope Seal Auth (1 KiB) | Envelope | 250 | 552.7 µs | **1.12 ms** | 2.97 ms | 4.69 ms | 1.37 ms | 894 ops/s |
| Hybrid Sig Sign (det.) | Signature | 250 | 1.08 ms | **1.14 ms** | 1.42 ms | 1.76 ms | 1.16 ms | 879 ops/s |
| SLH-DSA-256f Verify (FIPS 205) | Root-of-Trust | 80 | 1.86 ms | **1.99 ms** | 2.41 ms | 2.76 ms | 2.00 ms | 504 ops/s |
| SLH-DSA-256f KeyGen (FIPS 205) | Root-of-Trust | 30 | 3.43 ms | **3.69 ms** | 4.03 ms | 4.23 ms | 3.68 ms | 271 ops/s |
| SLH-DSA-256f Sign (FIPS 205) | Root-of-Trust | 12 | 73.51 ms | **76.02 ms** | 82.34 ms | 82.34 ms | 76.24 ms | 13 ops/s |

*(Note: ML-DSA-87 hedged rejection sampling naturally exhibits a geometric right tail visible in the purple/gold scatter dots above; deterministic signing removes sampling variance where fault-attack hedging is not needed.)*

---

## 2. Key-Committing AEAD & STREAM Scaling Curves (`64 B` -> `16 MiB`) + Chunk-Size Tuning

![AEAD & STREAM Throughput Scaling and Chunk Size Sweep](charts/01_aead_stream_scaling.png)

### A. 11-Point Payload Scaling Curve

| Payload Size | CMT-4 AEAD Encrypt | CMT-4 AEAD Decrypt | STREAM Encrypt (64 KiB) | STREAM Decrypt (64 KiB) |
| ---: | ---: | ---: | ---: | ---: |
| 64 B | 18.1 MiB/s (3.4 µs) | 37.6 MiB/s (1.6 µs) | 1.1 MiB/s | 8.6 MiB/s |
| 256 B | 67.3 MiB/s (3.6 µs) | 110.6 MiB/s (2.2 µs) | 4.0 MiB/s | 31.3 MiB/s |
| 1 KiB | 232.1 MiB/s (4.2 µs) | 321.0 MiB/s (3.0 µs) | 17.0 MiB/s | 113.2 MiB/s |
| 4 KiB | 468.7 MiB/s (8.3 µs) | 475.8 MiB/s (8.2 µs) | 63.3 MiB/s | 279.0 MiB/s |
| 16 KiB | 582.3 MiB/s (26.8 µs) | 500.7 MiB/s (31.2 µs) | 196.9 MiB/s | 443.3 MiB/s |
| 64 KiB | 688.7 MiB/s (90.8 µs) | 518.7 MiB/s (120.5 µs) | 417.8 MiB/s | 472.3 MiB/s |
| 256 KiB | **706.3 MiB/s** (354.0 µs) | 548.6 MiB/s (455.7 µs) | 560.7 MiB/s | 478.0 MiB/s |
| 512 KiB | 654.3 MiB/s (764.1 µs) | **555.8 MiB/s** (899.5 µs) | 593.9 MiB/s | 477.6 MiB/s |
| 1 MiB | 655.0 MiB/s (1.53 ms) | 531.8 MiB/s (1.88 ms) | 606.3 MiB/s | **517.9 MiB/s** |
| 4 MiB | 656.0 MiB/s (6.10 ms) | 536.3 MiB/s (7.46 ms) | **611.5 MiB/s** | 474.9 MiB/s |
| 16 MiB | 617.4 MiB/s (25.92 ms) | 515.4 MiB/s (31.04 ms) | 576.4 MiB/s | 479.3 MiB/s |

### B. STREAM Chunk-Size Sweep (8 MiB Payload)

| Chunk Size | STREAM Encrypt | STREAM Decrypt | Total Framing Overhead |
| ---: | ---: | ---: | ---: |
| 4 KiB | 348.6 MiB/s (22.95 ms) | 306.4 MiB/s (26.11 ms) | 157,735 B (1.880%) |
| 16 KiB | 494.6 MiB/s (16.17 ms) | 435.3 MiB/s (18.38 ms) | 39,463 B (0.470%) |
| **64 KiB *(default)*** | 560.4 MiB/s (14.28 ms) | 457.4 MiB/s (17.49 ms) | **9,895 B (0.118%)** |
| **256 KiB** | **602.7 MiB/s** (13.27 ms) | **506.2 MiB/s** (15.80 ms) | 2,503 B (0.030%) |
| 1 MiB | 586.8 MiB/s (13.63 ms) | 483.7 MiB/s (16.54 ms) | 655 B (0.008%) |

---

## 3. Multi-Core Parallel Scaling (`1 -> 8` OS Threads)

Each thread runs an independent lock-free `QryptonRng` instance with zero shared mutex contention:

![Multi-Core Scaling 1 to 8 Threads](charts/03_multicore_scaling.png)

| Threads | Hybrid KEM Encapsulate | Signcrypted OpenAuth (1 KiB) | CMT-4 AEAD Encrypt (64 KiB) |
| ---: | ---: | ---: | ---: |
| 1T | 5,489 ops/s | 2,454 ops/s | 0.63 GiB/s |
| 2T | 10,221 ops/s (1.86x) | 4,643 ops/s (1.89x) | 0.95 GiB/s (1.52x) |
| 4T | 16,366 ops/s (2.98x) | 8,203 ops/s (3.34x) | 2.18 GiB/s (3.49x) |
| 6T | 19,041 ops/s (3.47x) | 8,964 ops/s (3.65x) | 2.84 GiB/s (4.54x) |
| **8T** | **29,046 ops/s (5.29x)** | **14,743 ops/s (6.01x)** | **3.68 GiB/s (5.88x)** |

*(Apple M1 Pro consists of 6 Performance cores + 2 Efficiency cores; speedup scales cleanly up to ~6.0x across mixed P+E cores.)*

---

## 4. All 10 Languages FFI Benchmark (`make polyglot-bench`)

Every language executes a complete **Suite `0x0002` Signcrypted Roundtrip (`seal_authenticated` + `open_authenticated`, 1 KiB payload, 100 iterations)** against the hardened `c03722c` 72-symbol `libqrypton_ffi.dylib`, plotting every single sample dot (*titik-titik*) alongside `p50` diamonds and `p95` tails:

![10-Language FFI Benchmark with Sample Dots](charts/04_polyglot_10_languages.png)

| Language | Binding Mechanism | p50 | p95 | p99 | Mean | Throughput | Status |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | :---: |
| **Java (JDK 27)** | JNI C bridge (`libqrypton_ffi`) | 1,534.8 µs | 2,988.0 µs | 4,588.1 µs | 1,675.2 µs | **652 ops/s** | **PASS** |
| **Go** | `cgo` (`libqrypton_ffi`) | 1,619.2 µs | 3,388.8 µs | 4,357.0 µs | 1,864.5 µs | **618 ops/s** | **PASS** |
| **Node.js / TS** | Native N-API addon (`libqrypton_ffi`) | 1,638.0 µs | 3,623.0 µs | 4,105.0 µs | 1,886.2 µs | **610 ops/s** | **PASS** |
| **Swift 6** | Direct C modulemap (`CQrypton`) | 1,700.2 µs | 4,303.6 µs | 7,155.0 µs | 2,140.0 µs | **588 ops/s** | **PASS** |
| **C++20** | Header-only RAII (`qrypton.hpp`) | 1,730.5 µs | 4,530.5 µs | 8,098.1 µs | 2,117.6 µs | **578 ops/s** | **PASS** |
| **C11** | Direct C ABI (`libqrypton_ffi`) | 1,740.0 µs | 4,408.0 µs | 5,597.0 µs | 1,977.0 µs | **575 ops/s** | **PASS** |
| **Ruby** | Stdlib `Fiddle` (`libqrypton_ffi`) | 1,764.0 µs | 4,256.0 µs | 5,638.0 µs | 2,092.3 µs | **567 ops/s** | **PASS** |
| **C# / .NET 10** | P/Invoke (`libqrypton_ffi`) | 1,854.9 µs | 3,561.5 µs | 4,354.4 µs | 1,967.2 µs | **539 ops/s** | **PASS** |
| **Python 3** | Stdlib `ctypes` (`libqrypton_ffi`) | 1,858.1 µs | 4,245.0 µs | 5,415.8 µs | 2,128.8 µs | **538 ops/s** | **PASS** |
| **Rust** *(baseline)* | Native crate (`forbid(unsafe_code)`) | 1,938.2 µs | 4,233.2 µs | 6,012.1 µs | 2,193.6 µs | **516 ops/s** | **PASS** |

*(Variance between languages on 100 iterations is dominated by ML-DSA-87's randomized rejection-sampling loop rather than FFI boundary overhead, which is `< 2 µs` across all runtimes.)*

---

## 5. Constant-Time & Side-Channel Interleaved Timing Telemetry (A/B/B/A Protocol)

Interleaved scatter dot plots (*titik-titik* per iteration) and overlaid histograms testing for timing side-channels:

![Constant-Time and Side-Channel Interleaved Timing Distribution](charts/05_sidechannel_timing_distribution.png)

| Timing Experiment | Class A p50 | Class B p50 | Median Ratio | Welch's $t$ | Audit Finding |
| :--- | ---: | ---: | ---: | ---: | :--- |
| **ML-KEM-1024 IND-CCA2 Decapsulation** (`Valid CT` vs `Implicit Reject CT`, 1,000 samples) | 159.29 µs | 158.83 µs | **0.997x** | +0.17 | **Indistinguishable** — FIPS 203 constant-time implicit rejection verified to 0.46 µs ($|t| < 1$). |
| **Hybrid Sig Non-Short-Circuit AND** (`Bad Ed25519` vs `Bad ML-DSA-87`, 500 samples) | 156.67 µs | 202.92 µs | 1.295x | -15.45 | Both Ed25519 and ML-DSA-87 execute unconditionally (publicly verifiable inputs; ML-DSA-87 fast-path norm check exits earlier when tampered signature violates norm bounds). |
| **CMT-4 AEAD Rejection Path** (`Bad Commit Tag` vs `Bad Poly1305 Tag`, 1,000 samples) | 3.08 µs | 2.50 µs | 0.811x | +5.88 | `chacha20poly1305::decrypt_in_place` skips the 1 KiB ChaCha20 XOR loop on Poly1305 failure (~0.58 µs faster than valid-Poly1305 + bad-commit-tag, which still wipes plaintext via `zeroize`). |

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

## 7. Automated Security & Conformance Test Suites (`21/21` Demo + `61/61` Upstream + `16/16` Attacks)

### A. Demo Integration, Concurrency, Entropy & Hardening Suite ([`tests/demo_tests.rs`](tests/demo_tests.rs) — `21/21 PASS`)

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
| 17 | `test_17_authenticated_stream_suite_0005_poisoned_finish_and_fail_fast` | Suite `0x0005` Verify-before-Decrypt streaming, fail-fast chunk validation & poisoned `StreamDecryptor::finish()` defense | **PASS** |
| 18 | `test_18_mutually_authenticated_ratchet_uks_reflection_and_nonce_tamper` | Mutually authenticated PQ Double Ratchet UKS, reflection/role-swap, and wire-nonce atomic rollback | **PASS** |
| 19 | `test_19_zeroizing_hkdf_sha3_512_bounds_and_overflow_wipe` | RFC 5869 `kdf::hkdf_sha3_512` max 16,320 B, overflow buffer wiping, and 1-bit avalanche | **PASS** |
| 20 | `test_20_cross_suite_confusion_matrix_all_5_suites` | Full 20-pair cross-suite confusion rejection across `0x0001..0x0005` | **PASS** |
| 21 | `test_21_slh_dsa_256f_256s_context_bounds_and_cross_param_rejection` | FIPS 205 `255 B` / `256 B` context limits and `256f <-> 256s` cross-parameter rejection | **PASS** |

### B. 16-Vector Red-Team Attack Simulator ([`examples/05_attack_simulator.rs`](examples/05_attack_simulator.rs) — `16/16 BLOCKED`)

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
| 13 | Poisoned STREAM `finish()` Bypass Attempt | `qrypton: authentication failed` | **BLOCKED** |
| 14 | Mutual Ratchet Reflection / UKS Attack | `qrypton: signature verification failed` | **BLOCKED** |
| 15 | Cross-Suite Stream Confusion (`0x05 -> 0x03`) | `qrypton: unsupported cipher suite` | **BLOCKED** |
| 16 | HKDF-SHA3-512 Overflow + Buffer Wipe | `cryptographic primitive failure (wiped=true)` | **BLOCKED** |

### C. Upstream Workspace Verification (`code-alchemica/qrypton` @ `c03722c`)
- **Unit tests (`src/`)**: **22 / 22 PASS**
- **NIST ACVP + RFC KATs (`tests/nist_kat.rs`)**: **7 / 7 PASS** (FIPS 203 ML-KEM-1024, FIPS 204 ML-DSA-87, FIPS 205 SLH-DSA-256, RFC 7748 X25519, RFC 8032 Ed25519, IETF XChaCha20-Poly1305)
- **Core Offensive/Defensive Security Suite (`tests/security_suite.rs`)**: **24 / 24 PASS**
- **Dedicated 72-Symbol C ABI Security Suite (`crates/qrypton-ffi/tests/ffi_security_suite.rs`)**: **8 / 8 PASS** (NULL/overflow fuzz, poisoned out-params, symlink/hardlink/0600/atomic-temp file-streaming attacks, single-use pending sessions)

---

## 8. Included Runnable Examples (`make examples`)

- [`examples/01_zero_trust_vault.rs`](examples/01_zero_trust_vault.rs) — Authenticated secret vault (Suite `0x0002`), `RLIMIT_CORE=0`, redacted `Debug`, `"QRYP"` header telemetry
- [`examples/02_pq_double_ratchet_chat.rs`](examples/02_pq_double_ratchet_chat.rs) — Post-quantum Double Ratchet messenger (PFS + PCS + replay & forged-ratchet atomic defense)
- [`examples/03_encrypted_streaming_backup.rs`](examples/03_encrypted_streaming_backup.rs) — 4 MiB STREAM encrypted backup + truncation & trailing-byte defense
- [`examples/04_firmware_root_of_trust.rs`](examples/04_firmware_root_of_trust.rs) — FIPS 205 SLH-DSA-SHAKE-256f & 256s stateless hash-based Root of Trust signing
- [`examples/05_attack_simulator.rs`](examples/05_attack_simulator.rs) — Interactive **16-vector** red-team offensive security suite
- [`examples/06_password_vault_and_auth.rs`](examples/06_password_vault_and_auth.rs) — Zero-Trust Password Security: **Argon2id (64 MiB) + Qrypton CMT-4 AEAD** Password-Based Encryption (with KDF-downgrade & cross-context AAD defense) + **Database Password Auth with Qrypton Server Pepper-at-Rest** (user-bound AAD & seamless offline pepper rotation)

---

## License

Dual-licensed under **[Apache-2.0](LICENSE-APACHE)** or **[MIT](LICENSE-MIT)**, matching [`code-alchemica/qrypton`](https://github.com/code-alchemica/qrypton).
