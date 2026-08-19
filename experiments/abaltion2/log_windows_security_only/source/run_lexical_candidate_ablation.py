#!/usr/bin/env python3
"""Add Windows lexical candidates to a fixed prompt-only run and revalidate."""

import argparse
import csv
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "experiments/ablation/scripts"))

import run_full_pipeline_model_comparison as base  # noqa: E402
import run_windows_log_ablation_preview as proven_windows  # noqa: E402
from run_security_only_experiment import (  # noqa: E402
    GOLD_V2, PIPELINE_INPUT, clean, robust_call_json, strict_score,
)

SOURCE_RUN = ROOT / "experiments/ablation/model_comparison/llama3_1_8b_windows_security_only_v8_windows_prompt/LOG"
OUT_RUN = ROOT / "experiments/ablation/model_comparison/llama3_1_8b_windows_security_only_v8_windows_prompt_lexical_v2/LOG"


def lexical_candidates(text: str) -> set[str]:
    t = text.lower()
    found = set()
    rules = [
        (("logontype=\"10\"" in t or "logon_type=10" in t or "logon type 10" in t), "T1021.001"),
        ("powershell" in t, "T1059.001"),
        (bool(re.search(r'process="[^"]*cmd\.exe"|commandline="cmd\.exe\b', t)), "T1059.003"),
        ("whoami" in t, "T1033"),
        ("ipconfig" in t, "T1016"),
        ("net user" in t, "T1087.001"),
        ("vssadmin" in t and ("delete" in t or "shadow" in t), "T1490"),
        (("eventid=1102" in t or "eventid 1102" in t or "wevtutil" in t) and ("clear" in t or " cl security" in t), "T1070.001"),
        (("eventid=4698" in t or "eventid 4698" in t or "schtasks" in t) and ("create" in t or "/create" in t), "T1053.005"),
        (("eventid=4720" in t or "eventid 4720" in t), "T1136.001"),
        (("eventid=4732" in t or "eventid 4732" in t) and "administrator" in t, "T1098.007"),
        ("regsvr32" in t, "T1218.010"),
        ("rundll32" in t, "T1218.011"),
        ("certutil" in t and ("http" in t or "urlcache" in t), "T1105"),
        ("bitsadmin" in t and ("transfer" in t or "http" in t), "T1197"),
        (("eventid=4697" in t or "eventid 4697" in t) and "service" in t, "T1543.003"),
        ("set-mppreference" in t and ("disable" in t or "$true" in t), "T1562.001"),
        (("invoke-webrequest" in t or "download" in t) and "http" in t, "T1105"),
    ]
    for matched, tid in rules:
        if matched:
            found.add(tid)
    if "eventid=4625" in t or "eventid 4625" in t:
        accounts = set(re.findall(r'account="([^"]+)"', t))
        found.add("T1110.001" if len(accounts) == 1 else "T1110")
    return found


def validator_prompt() -> str:
    return proven_windows.WINDOWS_VALIDATOR_PROMPT.replace(
        "EventID 7045 service installation", "Security EventID 4697 service installation"
    ).replace(
        "LogonType 10 remote interactive logon -> T1021.001 and T1078 when supported;",
        "LogonType 10 remote interactive logon -> T1021.001 only; do not infer T1078 from a successful logon alone;",
    )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", default="llama3.1:8b")
    args = parser.parse_args()
    base.call_json = robust_call_json
    OUT_RUN.joinpath("intermediate").mkdir(parents=True, exist_ok=True)
    OUT_RUN.joinpath("predictions").mkdir(parents=True, exist_ok=True)
    OUT_RUN.joinpath("results").mkdir(parents=True, exist_ok=True)

    batches = {int(x["batch_id"]): x for x in json.loads(PIPELINE_INPUT.read_text())}
    contexts = {}
    for line in (SOURCE_RUN / "intermediate/log_context_action.jsonl").read_text().splitlines():
        obj = json.loads(line); contexts[int(obj["batch_id"])] = obj.get("llm_context", "")
    existing = defaultdict(Counter)
    for line in (SOURCE_RUN / "intermediate/log_action_candidates.jsonl").read_text().splitlines():
        obj = json.loads(line); existing[int(obj["batch_id"])].update(obj.get("vote", {}))

    candidate_rows = []
    for batch_id in range(1, 21):
        counter = existing[batch_id].copy()
        raw = "\n".join(batches[batch_id].get("input_logs", []))
        lex = sorted(lexical_candidates(raw))
        for tid in lex:
            counter[tid] += 2  # deterministic lexical evidence bonus; FAISS k remains unchanged
        # Prefer an evidence-specific sub-technique over its generic parent in
        # the fixed-size candidate list; this is hierarchy deduplication, not
        # a top-k increase.
        for parent, child in [("T1110", "T1110.001"), ("T1021", "T1021.001")]:
            if child in lex:
                counter.pop(parent, None)
        ranked = [tid for tid, _ in counter.most_common(10)]
        candidate_rows.append({
            "batch_id": batch_id, "faiss_per_action_k": 5, "window_top_k": 10,
            "lexical_candidates": lex, "technique_scores": dict(counter),
            "ranked_techniques": ranked,
        })
    cand_path = OUT_RUN / "intermediate/log_candidates_set.jsonl"
    cand_path.write_text("".join(json.dumps(x) + "\n" for x in candidate_rows))

    id2name = base.load_technique_meta()
    predictions = []
    for row in candidate_rows:
        batch_id = row["batch_id"]
        evidence = contexts.get(batch_id, "")
        candidates = row["ranked_techniques"]
        final = [] if not evidence or not candidates else base.validate(
            args.model, validator_prompt(), "Log Narrative", evidence, candidates, id2name
        )
        allowed = set(candidates)
        final = [x for x in final if isinstance(x, dict) and base.clean_ttp(x.get("technique_id")) in allowed]
        pred = [base.clean_ttp(x.get("technique_id")) for x in final if base.clean_ttp(x.get("technique_id"))]
        predictions.append({"id": batch_id, "pred_ttps": pred, "validated_ttp_list": final})
        print(f"[{args.model}] lexical validator batch={batch_id} pred={len(pred)}", flush=True)
    pred_path = OUT_RUN / "predictions/log_full.jsonl"
    pred_path.write_text("".join(json.dumps(x) + "\n" for x in predictions))

    gold = {str(x["id"]): clean(x["gold_ttps"]) for x in map(json.loads, GOLD_V2.read_text().splitlines())}
    pred_map = {str(x["id"]): clean(x["pred_ttps"]) for x in predictions}
    exact = strict_score(gold, pred_map)
    pg = {k: {x.split(".", 1)[0] for x in v} for k, v in gold.items()}
    pp = {k: {x.split(".", 1)[0] for x in v} for k, v in pred_map.items()}
    parent = strict_score(pg, pp)
    metric_path = OUT_RUN / "results/security_only_strict_metrics.csv"
    with metric_path.open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["scope", *exact.keys()]); writer.writeheader()
        writer.writerow({"scope": "exact_all_windows", **exact})
        writer.writerow({"scope": "parent_all_windows", **parent})
    print(metric_path)


if __name__ == "__main__":
    main()
