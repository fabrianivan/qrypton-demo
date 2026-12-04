//! Shared helpers for Qrypton showcase binaries, examples, and tests.

use qrypton::{QryptonError, Result};
use std::time::{Duration, Instant};

/// Timing statistics computed over `N` benchmark iterations.
#[derive(Debug, Clone)]
pub struct BenchStats {
    /// Human-readable operation name.
    pub name: &'static str,
    /// Number of measured iterations.
    pub iterations: usize,
    /// Median (p50) latency in microseconds.
    pub p50_us: f64,
    /// 95th percentile latency in microseconds.
    pub p95_us: f64,
    /// Mean latency in microseconds.
    pub mean_us: f64,
    /// Throughput in operations per second (based on median).
    pub ops_per_sec: f64,
    /// Optional data throughput in MiB/s when `bytes_per_op > 0`.
    pub mib_per_sec: Option<f64>,
}

/// Measure `f` for `warmup` unrecorded runs followed by `iters` timed runs.
pub fn measure<F>(
    name: &'static str,
    warmup: usize,
    iters: usize,
    bytes_per_op: usize,
    mut f: F,
) -> Result<BenchStats>
where
    F: FnMut() -> Result<()>,
{
    for _ in 0..warmup {
        f()?;
    }
    let mut samples = Vec::with_capacity(iters);
    for _ in 0..iters {
        let t0 = Instant::now();
        f()?;
        samples.push(t0.elapsed());
    }
    samples.sort_unstable();
    let total_ns: u128 = samples.iter().map(Duration::as_nanos).sum();
    let mean_us = (total_ns as f64 / iters.max(1) as f64) / 1_000.0;
    let p50_us = samples
        .get(iters / 2)
        .map(|d| d.as_nanos() as f64 / 1_000.0)
        .ok_or(QryptonError::InvalidState)?;
    let p95_idx = ((iters as f64) * 0.95).floor() as usize;
    let p95_us = samples
        .get(p95_idx.min(iters.saturating_sub(1)))
        .map(|d| d.as_nanos() as f64 / 1_000.0)
        .ok_or(QryptonError::InvalidState)?;

    let ops_per_sec = if p50_us > 0.0 {
        1_000_000.0 / p50_us
    } else {
        0.0
    };
    let mib_per_sec = if bytes_per_op > 0 && p50_us > 0.0 {
        let secs = p50_us / 1_000_000.0;
        Some((bytes_per_op as f64 / (1024.0 * 1024.0)) / secs)
    } else {
        None
    };

    Ok(BenchStats {
        name,
        iterations: iters,
        p50_us,
        p95_us,
        mean_us,
        ops_per_sec,
        mib_per_sec,
    })
}

/// Format bytes as compact hex prefix.
pub fn hex_prefix(bytes: &[u8], n: usize) -> String {
    bytes
        .iter()
        .take(n)
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join("")
}
