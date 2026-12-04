"""Reproduce the README results: detection table + threshold sweep plot.

    python scripts/make_results.py            # table to stdout, docs/results.md
    python scripts/make_results.py --plot     # also docs/threshold_sweep.png (needs matplotlib)
"""

from __future__ import annotations

import argparse
import time
from pathlib import Path

from authlog_triage.detectors import Thresholds, detect
from authlog_triage.evaluate import run_seeds
from authlog_triage.generate import generate
from authlog_triage.parser import parse_lines

SEEDS = range(50)
DOCS = Path(__file__).resolve().parent.parent / "docs"
LABELS = {
    "ssh_brute_force": "Password guessing, one account (T1110.001)",
    "ssh_password_spray": "Password spraying (T1110.003)",
    "ssh_success_after_failures": "Successful login after failures (T1078)",
    "slow_ssh_brute_force": "Low-and-slow guessing, ~1 try / 10 min (expected miss)",
}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--plot", action="store_true")
    args = ap.parse_args()

    total = run_seeds(SEEDS)
    n_lines = sum(len(generate(seed=s)[0]) for s in SEEDS)

    lines, _ = generate(seed=0)
    big = lines * 50
    t = time.perf_counter()
    detect(parse_lines(big, year=2026))
    rate = len(big) / (time.perf_counter() - t)

    out = [
        f"Default thresholds, {len(SEEDS)} synthetic 24-hour logs (seeds 0-{len(SEEDS) - 1}), {n_lines:,} lines in total.",
        "",
        "| Injected scenario | Injected | Detected |",
        "| --- | ---: | ---: |",
    ]
    for rule, label in LABELS.items():
        out.append(f"| {label} | {total.scenarios[rule]} | {total.detected[rule]} |")
    out += [
        "",
        f"Alerts raised on non-attacker IPs (false alerts): **{total.false_alerts}** of {total.total_alerts} alerts.",
        f"Throughput on this machine: about {rate / 1000:.0f}k log lines per second (single process).",
    ]
    text = "\n".join(out)
    print(text)
    DOCS.mkdir(exist_ok=True)
    (DOCS / "results.md").write_text(text + "\n", encoding="utf-8")

    if args.plot:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt

        xs = list(range(2, 21))
        detected, false = [], []
        for n in xs:
            s = run_seeds(SEEDS, Thresholds(brute_force_failures=n))
            # the compromise scenario is also a guessing burst, so both rules count here
            detected.append(100 * s.detected["ssh_brute_force"] / s.scenarios["ssh_brute_force"])
            false.append(s.false_alerts / len(SEEDS))
        fig, ax1 = plt.subplots(figsize=(7, 3.8), dpi=90)
        ax1.plot(xs, detected, marker="o", color="#1f6f8b", label="brute-force scenarios detected (%)")
        ax1.set_xlabel("failures per IP+user within 300 s needed to alert")
        ax1.set_ylabel("scenarios detected (%)", color="#1f6f8b")
        ax1.set_ylim(0, 105)
        ax1.set_xticks(xs[::2])
        ax2 = ax1.twinx()
        ax2.plot(xs, false, marker="s", color="#c0392b", label="false alerts per 24 h log")
        ax2.set_ylabel("false alerts per 24 h log", color="#c0392b")
        ax2.set_ylim(bottom=0)
        ax1.axvline(Thresholds().brute_force_failures, color="grey", linestyle="--", linewidth=1)
        ax1.set_title("Brute-force threshold sweep on synthetic logs (50 seeds)")
        fig.tight_layout()
        fig.savefig(DOCS / "threshold_sweep.png")
        print("\nthreshold, detected %, false alerts per log")
        for x, d, f in zip(xs, detected, false):
            print(f"{x:>3} {d:6.1f} {f:6.2f}")


if __name__ == "__main__":
    main()
