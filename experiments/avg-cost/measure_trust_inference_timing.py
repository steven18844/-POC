#!/usr/bin/env python3
import csv
import statistics
import sys
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SRC_DIR = ROOT / "src"
sys.path.insert(0, str(SRC_DIR))

import weighted_threat_matcher as matcher  # noqa: E402


OUT_DIR = ROOT / "experiments" / "avg-cost"
OUT_PATH = OUT_DIR / "trust_inference_timing.csv"


def timed_call(fn):
    start = time.perf_counter()
    result = fn()
    return result, time.perf_counter() - start


def main() -> None:
    repeats = 200

    _, cti_load_sec = timed_call(lambda: matcher.load_cti_db(matcher.DEFAULT_CTI_PATH))
    cti_db = matcher.load_cti_db(matcher.DEFAULT_CTI_PATH)

    _, log_load_sec = timed_call(lambda: matcher.load_log_gold(matcher.DEFAULT_LOG_GOLD_PATH))
    logs = matcher.load_log_gold(matcher.DEFAULT_LOG_GOLD_PATH)

    _, weight_load_sec = timed_call(lambda: matcher.load_ttp_weights(matcher.DEFAULT_ATTACK_PATH))
    weights = matcher.load_ttp_weights(matcher.DEFAULT_ATTACK_PATH)

    run_times = []
    for _ in range(repeats):
        _, elapsed = timed_call(lambda: matcher.build_rankings(logs, cti_db, weights))
        run_times.append(elapsed)

    log_count = len(logs)
    cti_count = len(cti_db)
    pair_count = log_count * cti_count
    total_inference_sec = sum(run_times)

    rows = [
        {
            "dataset": "trust_inference",
            "stage": "load_cti_db",
            "calls": 1,
            "avg_sec": f"{cti_load_sec:.6f}",
            "median_sec": "NA",
            "total_sec": f"{cti_load_sec:.6f}",
            "avg_basis": "per CTI database load",
            "experiment_quantity": f"{cti_count} CTI documents",
            "data_time_range": "CTI publication years 2020-2026",
            "coverage_duration": "7 publication years (inclusive)",
            "note": f"loaded {cti_count} CTI docs",
        },
        {
            "dataset": "trust_inference",
            "stage": "load_log_gold",
            "calls": 1,
            "avg_sec": f"{log_load_sec:.6f}",
            "median_sec": "NA",
            "total_sec": f"{log_load_sec:.6f}",
            "avg_basis": "per LOG gold load",
            "experiment_quantity": f"{log_count} LOG queries / 500 source records",
            "data_time_range": "Dec 10 06:55:46-Dec 10 09:12:37 (year and timezone unavailable)",
            "coverage_duration": "02:16:51",
            "note": f"loaded {log_count} LOG gold rows",
        },
        {
            "dataset": "trust_inference",
            "stage": "load_ttp_weights",
            "calls": 1,
            "avg_sec": f"{weight_load_sec:.6f}",
            "median_sec": "NA",
            "total_sec": f"{weight_load_sec:.6f}",
            "avg_basis": "per MITRE weight load",
            "experiment_quantity": "one MITRE ATT&CK bundle",
            "data_time_range": "not applicable",
            "coverage_duration": "not applicable",
            "note": "loaded MITRE tactic weights",
        },
        {
            "dataset": "trust_inference",
            "stage": "full_ranking_run",
            "calls": repeats,
            "avg_sec": f"{statistics.mean(run_times):.6f}",
            "median_sec": f"{statistics.median(run_times):.6f}",
            "total_sec": f"{total_inference_sec:.6f}",
            "avg_basis": "per full ranking run",
            "experiment_quantity": f"{repeats} runs / {log_count} LOG queries x {cti_count} CTI documents per run",
            "data_time_range": "CTI publication years 2020-2026; OpenSSH LOG Dec 10 06:55:46-Dec 10 09:12:37",
            "coverage_duration": "7 CTI publication years (inclusive); 02:16:51 LOG coverage",
            "note": f"one run ranks {log_count} logs against {cti_count} CTI docs; baseline and weighted rankings are both produced",
        },
        {
            "dataset": "trust_inference",
            "stage": "per_log_full_ranking",
            "calls": repeats * log_count,
            "avg_sec": f"{total_inference_sec / (repeats * log_count):.6f}",
            "median_sec": "NA",
            "total_sec": f"{total_inference_sec:.6f}",
            "avg_basis": f"per LOG query against {cti_count} CTI documents",
            "experiment_quantity": f"{repeats * log_count} LOG-query rankings / {repeats * pair_count} comparisons total",
            "data_time_range": "CTI publication years 2020-2026; OpenSSH LOG Dec 10 06:55:46-Dec 10 09:12:37",
            "coverage_duration": "7 CTI publication years (inclusive); 02:16:51 LOG coverage",
            "note": "average per LOG query against all CTI docs",
        },
        {
            "dataset": "trust_inference",
            "stage": "per_log_cti_pair",
            "calls": repeats * pair_count,
            "avg_sec": f"{total_inference_sec / (repeats * pair_count):.9f}",
            "median_sec": "NA",
            "total_sec": f"{total_inference_sec:.6f}",
            "avg_basis": "per LOG-CTI TTP-set comparison",
            "experiment_quantity": f"{repeats * pair_count} comparisons",
            "data_time_range": "CTI publication years 2020-2026; OpenSSH LOG Dec 10 06:55:46-Dec 10 09:12:37",
            "coverage_duration": "7 CTI publication years (inclusive); 02:16:51 LOG coverage",
            "note": "average per LOG-CTI TTP-set comparison",
        },
    ]

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    with OUT_PATH.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "dataset",
                "stage",
                "calls",
                "avg_sec",
                "median_sec",
                "total_sec",
                "avg_basis",
                "experiment_quantity",
                "data_time_range",
                "coverage_duration",
                "note",
            ],
        )
        writer.writeheader()
        writer.writerows(rows)

    print(f"[OK] wrote {OUT_PATH}")
    for row in rows:
        print(
            f"{row['dataset']},{row['stage']},calls={row['calls']},"
            f"avg_sec={row['avg_sec']},median_sec={row['median_sec']},total_sec={row['total_sec']}"
        )


if __name__ == "__main__":
    main()
