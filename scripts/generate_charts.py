#!/usr/bin/env python3
"""Generate 6 publication-grade, GitHub-dark-native PNG charts with explicit data-point
markers and raw jittered sample dots ("titik-titik") from `results/benchmarks.json`
and `results/polyglot.json`.
"""

from __future__ import annotations

import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.ticker as ticker
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
BENCH_JSON = ROOT / "results" / "benchmarks.json"
POLY_JSON = ROOT / "results" / "polyglot.json"
OUT_DIR = ROOT / "charts"
OUT_DIR.mkdir(parents=True, exist_ok=True)

# GitHub-dark palette
BG = "#0d1117"
CARD = "#161b22"
GRID = "#30363d"
TEXT = "#e6edf3"
MUTED = "#8b949e"

CYAN = "#38bdf8"
EMERALD = "#34d399"
AMBER = "#fbbf24"
VIOLET = "#a78bfa"
ROSE = "#fb7185"
ORANGE = "#fb923c"
BLUE = "#60a5fa"

CAT_COLORS = {
    "AEAD": EMERALD,
    "KEM": CYAN,
    "Signature": VIOLET,
    "Envelope": AMBER,
    "Ratchet": ORANGE,
    "Root-of-Trust": ROSE,
}

plt.rcParams.update(
    {
        "figure.facecolor": BG,
        "axes.facecolor": CARD,
        "axes.edgecolor": GRID,
        "axes.labelcolor": TEXT,
        "axes.titlecolor": TEXT,
        "xtick.color": MUTED,
        "ytick.color": TEXT,
        "text.color": TEXT,
        "grid.color": GRID,
        "grid.alpha": 0.55,
        "grid.linestyle": "--",
        "legend.facecolor": CARD,
        "legend.edgecolor": GRID,
        "font.family": "DejaVu Sans",
        "font.size": 10,
    }
)


def fmt_us(us: float) -> str:
    if us >= 1_000_000:
        return f"{us / 1e6:.2f} s"
    if us >= 1_000:
        return f"{us / 1e3:.2f} ms"
    return f"{us:.1f} us"


def style_ax(ax):
    ax.grid(True, which="major", alpha=0.5, linewidth=0.7)
    ax.grid(True, which="minor", alpha=0.2, linewidth=0.4)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)


# ---------------------------------------------------------------------------
# Chart 1: AEAD & STREAM Payload Scaling + Chunk-Size Sweep
# ---------------------------------------------------------------------------
def chart_01_aead_stream_scaling(bench: dict) -> None:
    ps = bench["payload_scaling"]
    cs = bench["chunk_scaling"]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(15, 5.8), dpi=200)
    fig.patch.set_facecolor(BG)

    x_idx = np.arange(len(ps))
    labels = [p["label"] for p in ps]

    series = [
        ("CMT-4 AEAD Encrypt", [p["aead_enc_mib_s"] for p in ps], CYAN, "o", "-"),
        ("CMT-4 AEAD Decrypt", [p["aead_dec_mib_s"] for p in ps], EMERALD, "s", "-"),
        ("STREAM Encrypt (64 KiB)", [p["stream_enc_mib_s"] for p in ps], AMBER, "^", "--"),
        ("STREAM Decrypt (64 KiB)", [p["stream_dec_mib_s"] for p in ps], VIOLET, "D", "--"),
    ]
    for name, ys, col, mk, ls in series:
        ax1.plot(
            x_idx, ys, color=col, linestyle=ls, linewidth=2.2,
            marker=mk, markersize=7, markeredgecolor=BG, markeredgewidth=1.0,
            label=name, zorder=3,
        )
        # Annotate peak point with non-overlapping offsets
        peak_i = int(np.argmax(ys))
        y_off = {
            "CMT-4 AEAD Encrypt": 9,
            "CMT-4 AEAD Decrypt": 9,
            "STREAM Encrypt (64 KiB)": 9,
            "STREAM Decrypt (64 KiB)": -15,
        }.get(name, 9)
        ax1.annotate(
            f"{ys[peak_i]:.0f}",
            xy=(peak_i, ys[peak_i]),
            xytext=(0, y_off),
            textcoords="offset points",
            ha="center",
            fontsize=8.5,
            fontweight="bold",
            color=col,
        )

    ax1.set_xticks(x_idx)
    ax1.set_xticklabels(labels, rotation=32, ha="right", fontsize=8.5)
    ax1.set_ylabel("Throughput (MiB/s)", fontweight="bold")
    ax1.set_xlabel("Payload Size (log-spaced)", fontweight="bold")
    ax1.set_title("CMT-4 AEAD & STREAM Throughput Scaling (64 B -> 16 MiB)", fontweight="bold", pad=12)
    ax1.legend(loc="upper left", frameon=True, fontsize=8.8)
    style_ax(ax1)

    # Panel 2: STREAM chunk-size sweep (Throughput vs Overhead)
    cx = np.arange(len(cs))
    clabels = [c["label"] for c in cs]
    enc_m = [c["enc_mib_s"] for c in cs]
    dec_m = [c["dec_mib_s"] for c in cs]
    ov_kib = [c["overhead_bytes"] / 1024.0 for c in cs]

    l1 = ax2.plot(
        cx, enc_m, color=CYAN, linewidth=2.4, marker="o", markersize=8,
        markeredgecolor=BG, markeredgewidth=1.1, label="STREAM Encrypt (MiB/s)", zorder=4,
    )
    l2 = ax2.plot(
        cx, dec_m, color=EMERALD, linewidth=2.4, marker="s", markersize=8,
        markeredgecolor=BG, markeredgewidth=1.1, label="STREAM Decrypt (MiB/s)", zorder=4,
    )
    for i, (e, d) in enumerate(zip(enc_m, dec_m)):
        ax2.annotate(f"{e:.0f}", (i, e), xytext=(0, 8), textcoords="offset points", ha="center", fontsize=8.5, color=CYAN, fontweight="bold")
        ax2.annotate(f"{d:.0f}", (i, d), xytext=(0, -15), textcoords="offset points", ha="center", fontsize=8.5, color=EMERALD, fontweight="bold")

    ax2_r = ax2.twinx()
    l3 = ax2_r.plot(
        cx, ov_kib, color=ROSE, linewidth=2.0, linestyle=":", marker="D", markersize=7,
        markeredgecolor=BG, markeredgewidth=1.0, label="Framing Overhead (KiB)", zorder=3,
    )
    ax2_r.set_ylabel("Framing Overhead on 8 MiB (KiB)", color=ROSE, fontweight="bold")
    ax2_r.tick_params(axis="y", colors=ROSE)
    ax2_r.spines["top"].set_visible(False)
    ax2_r.spines["right"].set_color(ROSE)
    ax2_r.set_yscale("log")

    ax2.set_xticks(cx)
    ax2.set_xticklabels(clabels, fontsize=9)
    ax2.set_xlabel("STREAM Chunk Size (8 MiB Payload)", fontweight="bold")
    ax2.set_ylabel("Throughput (MiB/s)", fontweight="bold")
    ax2.set_ylim(0, max(enc_m) * 1.22)
    ax2.set_title("STREAM Chunk-Size Tuning: Throughput vs Overhead", fontweight="bold", pad=12)
    style_ax(ax2)

    lines = l1 + l2 + l3
    ax2.legend(lines, [l.get_label() for l in lines], loc="lower center", frameon=True, fontsize=8.5)

    fig.suptitle(
        "Qrypton v0.1.0 (main @ c03722c) — Symmetric Key-Committing AEAD & STREAM Scaling (Apple M1 Pro, Release LTO)",
        fontsize=13, fontweight="bold", y=0.99,
    )
    fig.tight_layout(rect=[0, 0, 1, 0.94])
    fig.savefig(OUT_DIR / "01_aead_stream_scaling.png", dpi=200)
    plt.close(fig)


# ---------------------------------------------------------------------------
# Chart 2: Individual Sample Dot Plot ("Titik-Titik") + p50/p95/p99 Whiskers
# ---------------------------------------------------------------------------
def chart_02_primitive_latency_dots(bench: dict) -> None:
    prims = sorted(bench["primitives"], key=lambda r: r["p50_us"])
    rng = np.random.default_rng(42)

    fig, ax = plt.subplots(figsize=(14.5, 9.2), dpi=200)
    fig.patch.set_facecolor(BG)

    y_pos = np.arange(len(prims))
    seen_cats = set()

    for i, r in enumerate(prims):
        col = CAT_COLORS.get(r["category"], CYAN)
        samples = np.array(r["samples_us"], dtype=float)
        # Filter extreme GC/OS preemption outliers (> 6x p99) only for visual clarity; p99 whisker shows true tail
        vis = samples[samples <= max(r["p99_us"] * 1.4, r["p50_us"] * 2.5)]
        jitter = rng.uniform(-0.24, 0.24, size=len(vis))

        lbl = r["category"] if r["category"] not in seen_cats else None
        seen_cats.add(r["category"])

        # Raw sample dots ("titik-titik")
        ax.scatter(
            vis, np.full_like(vis, i) + jitter,
            s=14, color=col, alpha=0.45, edgecolors="none", zorder=2, label=lbl,
        )
        # p50 -> p95 -> p99 range whisker
        ax.plot([r["min_us"], r["p99_us"]], [i, i], color=TEXT, alpha=0.45, linewidth=1.2, zorder=3)
        ax.scatter([r["p95_us"]], [i], s=32, color=AMBER, marker="|", linewidths=2.2, zorder=4)
        ax.scatter([r["p99_us"]], [i], s=28, color=ROSE, marker="x", linewidths=1.5, zorder=4)
        # p50 median diamond
        ax.scatter(
            [r["p50_us"]], [i],
            s=72, color="#ffffff", edgecolor=col, linewidths=2.0, marker="D", zorder=5,
        )
        # Right annotation
        ax.text(
            max(r["p99_us"], r["p50_us"]) * 1.18, i,
            f"p50={fmt_us(r['p50_us'])}  ({r['ops_per_sec']:,.0f} ops/s)",
            va="center", ha="left", fontsize=8.3, color=TEXT,
        )

    ax.set_xscale("log")
    ax.set_yticks(y_pos)
    ax.set_yticklabels([r["name"] for r in prims], fontsize=9.2)
    ax.set_xlabel("Latency per Operation — Log Scale (microseconds, µs)", fontweight="bold")
    ax.set_xlim(left=0.8, right=max(r["p99_us"] for r in prims) * 8.5)
    ax.set_title(
        "Qrypton v0.1.0 (main @ c03722c) — Full Latency Distribution with Individual Sample Dots (p50 ♦ | p95 | | p99 ×)",
        fontsize=12.5, fontweight="bold", pad=14,
    )
    style_ax(ax)

    # Custom legend combining category dots + summary markers
    handles, labels = ax.get_legend_handles_labels()
    from matplotlib.lines import Line2D
    handles += [
        Line2D([0], [0], marker="D", color="w", markerfacecolor="#ffffff", markeredgecolor=TEXT, markersize=7, linestyle="None", label="p50 Median"),
        Line2D([0], [0], marker="|", color=AMBER, markersize=9, markeredgewidth=2.2, linestyle="None", label="p95 Tail"),
        Line2D([0], [0], marker="x", color=ROSE, markersize=7, markeredgewidth=1.6, linestyle="None", label="p99 Tail"),
    ]
    ax.legend(handles=handles, loc="lower right", frameon=True, ncol=2, fontsize=8.5)

    fig.tight_layout()
    fig.savefig(OUT_DIR / "02_primitive_latency_dots.png", dpi=200)
    plt.close(fig)


# ---------------------------------------------------------------------------
# Chart 3: Multi-Core Parallel Scaling (1, 2, 4, 6, 8 Threads)
# ---------------------------------------------------------------------------
def chart_03_multicore_scaling(bench: dict) -> None:
    mc = bench["multicore"]
    ts = np.array([m["threads"] for m in mc], dtype=float)

    panels = [
        ("Hybrid KEM Encapsulate", [m["kem_encaps_ops_s"] for m in mc], "ops/sec", CYAN, "o"),
        ("Signcrypted OpenAuthenticated (1 KiB)", [m["signcrypt_open_ops_s"] for m in mc], "ops/sec", VIOLET, "s"),
        ("CMT-4 AEAD Encrypt (64 KiB)", [m["aead_64k_gib_s"] for m in mc], "GiB/sec", EMERALD, "D"),
    ]

    fig, axes = plt.subplots(1, 3, figsize=(16, 5.2), dpi=200)
    fig.patch.set_facecolor(BG)

    for ax, (title, vals, unit, col, mk) in zip(axes, panels):
        vals = np.array(vals, dtype=float)
        ideal = vals[0] * ts
        speedup = vals[-1] / vals[0]

        ax.plot(ts, ideal, color=MUTED, linestyle=":", linewidth=1.6, label="Ideal Linear", zorder=2)
        ax.plot(
            ts, vals, color=col, linewidth=2.6, marker=mk, markersize=9,
            markeredgecolor=BG, markeredgewidth=1.2, label="Measured (Qrypton)", zorder=4,
        )
        ax.fill_between(ts, 0, vals, color=col, alpha=0.12, zorder=1)

        for x, y in zip(ts, vals):
            lbl = f"{y:.2f}" if unit == "GiB/sec" else f"{y:,.0f}"
            ax.annotate(
                lbl, (x, y), xytext=(0, 9), textcoords="offset points",
                ha="center", fontsize=8.5, fontweight="bold", color=col,
            )

        ax.text(
            0.05, 0.86, f"8-Core Speedup: {speedup:.2f}x",
            transform=ax.transAxes, fontsize=9.5, fontweight="bold",
            bbox=dict(boxstyle="round,pad=0.35", facecolor=BG, edgecolor=col, alpha=0.9),
            color=col,
        )
        ax.set_xticks(ts)
        ax.set_xticklabels([f"{int(t)}T" for t in ts])
        ax.set_xlabel("Concurrent OS Threads", fontweight="bold")
        ax.set_ylabel(f"Aggregate Throughput ({unit})", fontweight="bold")
        ax.set_title(title, fontweight="bold", pad=10)
        ax.set_ylim(0, max(ideal[-1], vals[-1]) * 1.15)
        ax.legend(loc="lower right", fontsize=8.2)
        style_ax(ax)

    fig.suptitle(
        "Qrypton v0.1.0 (main @ c03722c) — Multi-Core Parallel Scaling Across 1 to 8 Threads (Apple M1 Pro, Lock-Free Per-Thread RNG)",
        fontsize=12.8, fontweight="bold", y=0.99,
    )
    fig.tight_layout(rect=[0, 0, 1, 0.93])
    fig.savefig(OUT_DIR / "03_multicore_scaling.png", dpi=200)
    plt.close(fig)


# ---------------------------------------------------------------------------
# Chart 4: 10-Language Polyglot FFI Benchmark (Bars + Raw Sample Dots)
# ---------------------------------------------------------------------------
def chart_04_polyglot_10_languages(poly: list[dict]) -> None:
    rows = sorted(poly, key=lambda r: r["p50_us"])
    rust_p50 = next((r["p50_us"] for r in rows if r["language"] == "Rust"), rows[0]["p50_us"])
    rng = np.random.default_rng(7)

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(15.5, 6.2), dpi=200, gridspec_kw={"width_ratios": [1.45, 1.0]})
    fig.patch.set_facecolor(BG)

    y = np.arange(len(rows))
    palette = [EMERALD, CYAN, BLUE, VIOLET, AMBER, ORANGE, ROSE, "#2dd4bf", "#f472b6", "#c084fc"]

    for i, r in enumerate(rows):
        col = palette[i % len(palette)]
        samples = np.array(r["samples_us"], dtype=float)
        vis = samples[samples <= r["p95_us"] * 1.4]
        jitter = rng.uniform(-0.22, 0.22, size=len(vis))

        # Horizontal translucent bar up to p50
        ax1.barh(i, r["p50_us"], height=0.56, color=col, alpha=0.22, edgecolor=col, linewidth=1.2, zorder=2)
        # Raw sample dots ("titik-titik")
        ax1.scatter(vis, np.full_like(vis, i) + jitter, s=16, color=col, alpha=0.65, edgecolors="none", zorder=3)
        # p50 diamond + p95 whisker
        ax1.plot([r["p50_us"], r["p95_us"]], [i, i], color=TEXT, linewidth=1.5, alpha=0.75, zorder=4)
        ax1.scatter([r["p50_us"]], [i], s=68, color="#ffffff", edgecolor=col, linewidths=2.0, marker="D", zorder=5)
        ax1.text(
            max(r["p95_us"], r["p50_us"]) + 45, i,
            f"p50={r['p50_us']:.0f} us", va="center", fontsize=8.8, fontweight="bold", color=TEXT,
        )

        # Panel 2: Throughput lollipop chart
        ops = r["ops_per_sec"]
        delta_pct = ((r["p50_us"] - rust_p50) / rust_p50) * 100.0
        delta_str = "baseline" if r["language"] == "Rust" else f"{delta_pct:+.1f}%"
        ax2.hlines(i, 0, ops, color=col, linewidth=2.6, alpha=0.85, zorder=2)
        ax2.scatter([ops], [i], s=95, color=col, edgecolor=BG, linewidths=1.3, zorder=4)
        ax2.text(
            ops + 16, i, f"{ops:.0f} ops/s ({delta_str})",
            va="center", fontsize=8.6, color=TEXT, fontweight="bold",
        )

    ax1.set_yticks(y)
    ax1.set_yticklabels([r["language"] for r in rows], fontsize=9.8, fontweight="bold")
    ax1.invert_yaxis()
    ax1.set_xlabel("Suite 0x0002 Seal + Open Latency — 1 KiB Payload (µs, lower is better)", fontweight="bold")
    ax1.set_xlim(0, max(r["p95_us"] for r in rows) * 1.32)
    ax1.set_title("Per-Iteration Sample Dots & p50/p95 Latency", fontweight="bold", pad=10)
    style_ax(ax1)

    ax2.set_yticks(y)
    ax2.set_yticklabels([])
    ax2.invert_yaxis()
    ax2.set_xlabel("Roundtrip Throughput (ops/sec, higher is better)", fontweight="bold")
    ax2.set_xlim(0, max(r["ops_per_sec"] for r in rows) * 1.48)
    ax2.set_title("Throughput & FFI Overhead vs Native Rust", fontweight="bold", pad=10)
    style_ax(ax2)

    fig.suptitle(
        "Qrypton v0.1.0 (main @ c03722c) — All 10 Languages Calling Hardened libqrypton_ffi (72 C ABI Symbols, 100 iters each)",
        fontsize=12.6, fontweight="bold", y=0.98,
    )
    fig.tight_layout(rect=[0, 0, 1, 0.93])
    fig.savefig(OUT_DIR / "04_polyglot_10_languages.png", dpi=200)
    plt.close(fig)


# ---------------------------------------------------------------------------
# Chart 5: Side-Channel / Constant-Time Interleaved Scatter Dots + Histograms
# ---------------------------------------------------------------------------
def chart_05_sidechannel(bench: dict) -> None:
    pairs = bench["side_channel"]
    fig, axes = plt.subplots(2, 3, figsize=(16, 7.6), dpi=200)
    fig.patch.set_facecolor(BG)

    for col_i, p in enumerate(pairs):
        a = np.array(p["samples_a_us"], dtype=float)
        b = np.array(p["samples_b_us"], dtype=float)
        hi = np.percentile(np.concatenate([a, b]), 98) * 1.12
        lo = max(0.0, np.percentile(np.concatenate([a, b]), 1) * 0.88)

        # Top row: Raw interleaved iteration scatter dots ("titik-titik")
        ax_top = axes[0, col_i]
        idx = np.arange(len(a))
        ax_top.scatter(idx, np.clip(a, lo, hi), s=11, color=CYAN, alpha=0.6, edgecolors="none", label=p["label_a"])
        ax_top.scatter(idx, np.clip(b, lo, hi), s=11, color=ROSE, alpha=0.6, edgecolors="none", label=p["label_b"])
        ax_top.axhline(p["median_a_us"], color=CYAN, linestyle="--", linewidth=1.3)
        ax_top.axhline(p["median_b_us"], color=ROSE, linestyle=":", linewidth=1.3)
        ax_top.set_ylim(lo, hi)
        ax_top.set_title(p["name"], fontweight="bold", fontsize=10.5, pad=8)
        ax_top.set_xlabel("Interleaved Sample Index", fontsize=8.8)
        if col_i == 0:
            ax_top.set_ylabel("Execution Time (µs)", fontweight="bold")
        ax_top.legend(loc="upper right", fontsize=8.0, markerscale=1.4)
        style_ax(ax_top)

        # Bottom row: Overlaid distributions + median + Welch's t
        ax_bot = axes[1, col_i]
        bins = np.linspace(lo, hi, 32)
        ax_bot.hist(a[(a >= lo) & (a <= hi)], bins=bins, density=True, color=CYAN, alpha=0.45, edgecolor=CYAN, linewidth=0.8, label=f"{p['label_a']} (p50={p['median_a_us']:.1f} us)")
        ax_bot.hist(b[(b >= lo) & (b <= hi)], bins=bins, density=True, color=ROSE, alpha=0.42, edgecolor=ROSE, linewidth=0.8, label=f"{p['label_b']} (p50={p['median_b_us']:.1f} us)")
        ax_bot.axvline(p["median_a_us"], color=CYAN, linestyle="--", linewidth=1.6)
        ax_bot.axvline(p["median_b_us"], color=ROSE, linestyle=":", linewidth=1.6)
        ratio = p["median_a_us"] / max(p["median_b_us"], 1e-9)
        ax_bot.text(
            0.97, 0.72, f"median ratio: {ratio:.3f}x\nWelch t: {p['welch_t']:+.2f}",
            transform=ax_bot.transAxes, ha="right", va="top", fontsize=8.4,
            bbox=dict(boxstyle="round,pad=0.35", facecolor=BG, edgecolor=GRID),
            color=TEXT,
        )
        ax_bot.set_xlabel("Latency (µs)", fontsize=8.8)
        if col_i == 0:
            ax_bot.set_ylabel("Density", fontweight="bold")
        ax_bot.legend(loc="upper right", fontsize=7.8)
        style_ax(ax_bot)

    fig.suptitle(
        "Qrypton v0.1.0 (main @ c03722c) — Constant-Time & Oracle-Resistance Interleaved Timing Telemetry (A/B/B/A Protocol)",
        fontsize=12.8, fontweight="bold", y=0.99,
    )
    fig.tight_layout(rect=[0, 0, 1, 0.94])
    fig.savefig(OUT_DIR / "05_sidechannel_timing_distribution.png", dpi=200)
    plt.close(fig)


# ---------------------------------------------------------------------------
# Chart 6: Wire Overhead Scaling Curve + Exact Artifact Size Lollipop
# ---------------------------------------------------------------------------
def chart_06_wire_overhead(bench: dict) -> None:
    ws = bench["wire_scaling"]
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(15.5, 5.8), dpi=200, gridspec_kw={"width_ratios": [1.15, 1.0]})
    fig.patch.set_facecolor(BG)

    x = np.arange(len(ws))
    labels = [w["label"] for w in ws]

    for name, key, col, mk, y_off in [
        ("Suite 0x0002 Signcrypted (KEM + AEAD + Ed25519 + ML-DSA-87)", "signcrypted_overhead_pct", ROSE, "D", 10),
        ("Suite 0x0003 STREAM (64 KiB chunks)", "stream_overhead_pct", AMBER, "^", 10),
        ("Suite 0x0001 Anonymous (KEM + CMT-4 AEAD)", "anon_overhead_pct", CYAN, "o", -15),
    ]:
        ys = [w[key] for w in ws]
        ax1.plot(
            x, ys, color=col, linewidth=2.3, marker=mk, markersize=7.5,
            markeredgecolor=BG, markeredgewidth=1.0, label=name, zorder=4,
        )
        ax1.annotate(
            f"{ys[-1]:.3f}%", (x[-1], ys[-1]), xytext=(-4, y_off),
            textcoords="offset points", ha="right", fontsize=8.4, fontweight="bold", color=col,
        )

    ax1.axhline(1.0, color=EMERALD, linestyle=":", linewidth=1.2, alpha=0.8)
    ax1.text(0.1, 1.18, "1% overhead threshold", color=EMERALD, fontsize=8.0)
    ax1.set_yscale("log")
    ax1.set_xticks(x)
    ax1.set_xticklabels(labels, rotation=32, ha="right", fontsize=8.5)
    ax1.set_xlabel("Plaintext Payload Size", fontweight="bold")
    ax1.set_ylabel("Wire Framing Overhead (% — Log Scale)", fontweight="bold")
    ax1.set_title("Envelope Overhead % vs Payload Size (64 B -> 16 MiB)", fontweight="bold", pad=10)
    ax1.legend(loc="upper right", fontsize=8.0)
    style_ax(ax1)

    artifacts = [
        ("EnvelopeHeader (QRYP)", 15, EMERALD),
        ("StreamHeader", 39, EMERALD),
        ("SigningKey Seed", 64, CYAN),
        ("SLH-DSA-256f/s VK", 64, ROSE),
        ("CMT-4 AEAD Overhead", 72, EMERALD),
        ("KEM Secret Seed", 96, CYAN),
        ("KEM PublicKey", 1600, CYAN),
        ("KEM Ciphertext", 1600, CYAN),
        ("Hybrid VerifyingKey", 2624, VIOLET),
        ("Ratchet HandshakeInit", 3200, ORANGE),
        ("Hybrid Signature", 4691, VIOLET),
        ("SLH-DSA-256s Sig", 29792, ROSE),
        ("SLH-DSA-256f Sig", 49856, ROSE),
    ]
    ay = np.arange(len(artifacts))
    for i, (name, sz, col) in enumerate(artifacts):
        ax2.hlines(i, 10, sz, color=col, linewidth=2.4, alpha=0.85, zorder=2)
        ax2.scatter([sz], [i], s=78, color=col, edgecolor=BG, linewidths=1.1, zorder=4)
        ax2.text(sz * 1.18, i, f"{sz:,} B", va="center", fontsize=8.4, fontweight="bold", color=TEXT)

    ax2.set_xscale("log")
    ax2.set_xlim(10, 220_000)
    ax2.set_yticks(ay)
    ax2.set_yticklabels([a[0] for a in artifacts], fontsize=8.8)
    ax2.invert_yaxis()
    ax2.set_xlabel("Exact Canonical Size (bytes — Log Scale)", fontweight="bold")
    ax2.set_title("Qrypton Wire & Key Artifact Sizes", fontweight="bold", pad=10)
    style_ax(ax2)

    fig.suptitle(
        "Qrypton v0.1.0 (main @ c03722c) — Deterministic Wire Format & Post-Quantum Overhead Telemetry",
        fontsize=12.8, fontweight="bold", y=0.99,
    )
    fig.tight_layout(rect=[0, 0, 1, 0.94])
    fig.savefig(OUT_DIR / "06_wire_overhead_curve.png", dpi=200)
    plt.close(fig)


def main() -> None:
    bench = json.loads(BENCH_JSON.read_text())
    poly = json.loads(POLY_JSON.read_text())
    chart_01_aead_stream_scaling(bench)
    chart_02_primitive_latency_dots(bench)
    chart_03_multicore_scaling(bench)
    chart_04_polyglot_10_languages(poly)
    chart_05_sidechannel(bench)
    chart_06_wire_overhead(bench)
    print(f"Generated 6 publication-grade charts in {OUT_DIR}")


if __name__ == "__main__":
    main()
