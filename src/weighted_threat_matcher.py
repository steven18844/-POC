#!/usr/bin/env python3
import argparse
import csv
import json
import re
from pathlib import Path
from typing import Dict, Iterable, List, Set


ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = Path(__file__).resolve().parent

DEFAULT_CTI_PATH = SRC_DIR / "cti_validate_rank.jsonl"
DEFAULT_LOG_GOLD_PATH = ROOT / "experiments/ablation/gold/log_gold.jsonl"
DEFAULT_ATTACK_PATH = ROOT / "data/cti/enterprise-attack/enterprise-attack.json"
DEFAULT_OUT_DIR = ROOT / "experiments/trust_inference_weighted"
DEFAULT_RELEVANCE_GOLD_PATH = DEFAULT_OUT_DIR / "log_most_relevant_cti_gold.jsonl"

TTP_RE = re.compile(r"T\d{4}(?:\.\d{3})?")

STAGE_BY_TACTIC = {
    "reconnaissance": "initial",
    "resource-development": "initial",
    "initial-access": "initial",
    "execution": "middle",
    "persistence": "middle",
    "privilege-escalation": "middle",
    "defense-evasion": "middle",
    "credential-access": "middle",
    "discovery": "middle",
    "lateral-movement": "middle",
    "collection": "final",
    "command-and-control": "final",
    "exfiltration": "final",
    "impact": "final",
}

STAGE_WEIGHT = {
    "initial": 1.0,
    "middle": 1.5,
    "final": 2.0,
    "unknown": 1.0,
}


def clean_ttp(value: object) -> str:
    match = TTP_RE.search(str(value or ""))
    return match.group(0) if match else ""


def clean_set(values: Iterable[object]) -> Set[str]:
    return {tid for tid in (clean_ttp(v) for v in values) if tid}


def extract_clean_ttps(validated_list: list) -> Set[str]:
    ttps = set()
    for item in validated_list:
        if isinstance(item, dict):
            tid = clean_ttp(item.get("technique_id", ""))
            if tid:
                ttps.add(tid)
    return ttps


def load_cti_db(path: Path) -> Dict[str, Set[str]]:
    cti_db = {}
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            data = json.loads(line)
            doc_id = str(data.get("doc_id", "unknown"))
            ttps = extract_clean_ttps(data.get("validated_ttp_list", []))
            if ttps:
                cti_db[doc_id] = ttps
    return cti_db


def load_log_gold(path: Path) -> Dict[str, Set[str]]:
    logs = {}
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            data = json.loads(line)
            log_id = str(data.get("id"))
            ttps = clean_set(data.get("gold_ttps", []))
            if log_id and ttps:
                logs[log_id] = ttps
    return logs


def load_relevance_gold(path: Path) -> Dict[str, Set[str]]:
    rows = {}
    if not path.exists():
        return rows
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            data = json.loads(line)
            log_id = str(data.get("log_id"))
            cti_ids = set()
            if data.get("most_relevant_cti_id") is not None:
                cti_ids.add(str(data.get("most_relevant_cti_id")))
            for cti_id in data.get("relevant_cti_ids", []):
                cti_ids.add(str(cti_id))
            if log_id and cti_ids:
                rows[log_id] = cti_ids
    return rows


def load_ttp_weights(attack_path: Path) -> Dict[str, dict]:
    with attack_path.open("r", encoding="utf-8") as f:
        bundle = json.load(f)

    weights = {}
    for obj in bundle.get("objects", []):
        if obj.get("type") != "attack-pattern" or obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue

        technique_id = ""
        for ref in obj.get("external_references", []):
            if ref.get("source_name") == "mitre-attack":
                technique_id = clean_ttp(ref.get("external_id"))
                break
        if not technique_id:
            continue

        tactics = [
            phase.get("phase_name")
            for phase in obj.get("kill_chain_phases", [])
            if phase.get("kill_chain_name") == "mitre-attack" and phase.get("phase_name")
        ]
        stages = sorted({STAGE_BY_TACTIC.get(tactic, "unknown") for tactic in tactics})
        weight = max((STAGE_WEIGHT.get(stage, 1.0) for stage in stages), default=1.0)

        weights[technique_id] = {
            "weight": weight,
            "stages": stages or ["unknown"],
            "tactics": tactics,
        }

    return weights


def ttp_weight(ttp: str, weights: Dict[str, dict]) -> float:
    if ttp in weights:
        return float(weights[ttp]["weight"])
    parent = ttp.split(".")[0]
    return float(weights.get(parent, {"weight": 1.0})["weight"])


def ttp_meta(ttp: str, weights: Dict[str, dict]) -> dict:
    meta = weights.get(ttp) or weights.get(ttp.split(".")[0])
    if not meta:
        return {"weight": 1.0, "stages": ["unknown"], "tactics": []}
    return meta


def jaccard_score(left: Set[str], right: Set[str]) -> float:
    union = left | right
    return len(left & right) / len(union) if union else 0.0


def weighted_jaccard_score(left: Set[str], right: Set[str], weights: Dict[str, dict]) -> float:
    intersection = left & right
    union = left | right
    numerator = sum(ttp_weight(ttp, weights) for ttp in intersection)
    denominator = sum(ttp_weight(ttp, weights) for ttp in union)
    return numerator / denominator if denominator else 0.0


def build_rankings(logs: Dict[str, Set[str]], cti_db: Dict[str, Set[str]], weights: Dict[str, dict]) -> List[dict]:
    rankings = []
    for log_id, log_ttps in sorted(logs.items(), key=lambda item: int(item[0]) if item[0].isdigit() else item[0]):
        matches = []
        for cti_id, cti_ttps in cti_db.items():
            overlap = log_ttps & cti_ttps
            if not overlap:
                continue
            overlap_details = []
            for ttp in sorted(overlap):
                meta = ttp_meta(ttp, weights)
                overlap_details.append(
                    {
                        "technique_id": ttp,
                        "weight": meta["weight"],
                        "stages": meta["stages"],
                        "tactics": meta["tactics"],
                    }
                )
            matches.append(
                {
                    "matched_cti_id": cti_id,
                    "overlap_count": len(overlap),
                    "jaccard_score": round(jaccard_score(log_ttps, cti_ttps), 4),
                    "weighted_jaccard_score": round(weighted_jaccard_score(log_ttps, cti_ttps, weights), 4),
                    "overlapping_ttps": sorted(overlap),
                    "overlap_details": overlap_details,
                    "cti_ttps": sorted(cti_ttps),
                }
            )

        baseline_matches = sorted(
            matches,
            key=lambda row: (row["jaccard_score"], row["weighted_jaccard_score"], row["overlap_count"]),
            reverse=True,
        )
        weighted_matches = sorted(
            matches,
            key=lambda row: (row["weighted_jaccard_score"], row["jaccard_score"], row["overlap_count"]),
            reverse=True,
        )

        rankings.append(
            {
                "log_id": log_id,
                "gold_log_ttps": sorted(log_ttps),
                "total_cti_matches": len(matches),
                "baseline_ranking": baseline_matches,
                "weighted_ranking": weighted_matches,
            }
        )
    return rankings


def split_rankings(rankings: List[dict], ranking_key: str) -> List[dict]:
    output = []
    for row in rankings:
        score_name = "jaccard_score" if ranking_key == "baseline_ranking" else "weighted_jaccard_score"
        output.append(
            {
                "log_id": row["log_id"],
                "gold_log_ttps": row["gold_log_ttps"],
                "total_cti_matches": row["total_cti_matches"],
                "score_type": score_name,
                "match_details": row[ranking_key],
            }
        )
    return output


def topk_metrics(rankings: List[dict], ranking_key: str, topks=(1, 3, 5)) -> List[dict]:
    rows = []
    evaluated = len(rankings)
    for k in topks:
        hits = 0
        for row in rankings:
            gold_ttps = set(row["gold_log_ttps"])
            top_matches = row[ranking_key][:k]
            if any(gold_ttps & set(match["cti_ttps"]) for match in top_matches):
                hits += 1
        rows.append(
            {
                "method": "baseline_jaccard" if ranking_key == "baseline_ranking" else "weighted_jaccard",
                "k": k,
                "evaluated_logs": evaluated,
                "hits": hits,
                "hit_rate": hits / evaluated if evaluated else 0.0,
                "hit_definition": "any_gold_ttp_overlap",
            }
        )
    return rows


def topk_relevance_metrics(
    rankings: List[dict],
    relevance_gold: Dict[str, Set[str]],
    ranking_key: str,
    topks=(1, 3, 5),
) -> List[dict]:
    rows = []
    evaluated_rankings = [row for row in rankings if row["log_id"] in relevance_gold]
    evaluated = len(evaluated_rankings)
    for k in topks:
        hits = 0
        for row in evaluated_rankings:
            gold_cti_ids = relevance_gold[row["log_id"]]
            top_cti_ids = {match["matched_cti_id"] for match in row[ranking_key][:k]}
            if gold_cti_ids & top_cti_ids:
                hits += 1
        rows.append(
            {
                "method": "baseline_jaccard" if ranking_key == "baseline_ranking" else "weighted_jaccard",
                "hit_definition": "most_relevant_cti_id_in_topk",
                "k": k,
                "evaluated_logs": evaluated,
                "hits": hits,
                "hit_rate": hits / evaluated if evaluated else 0.0,
            }
        )
    return rows


def build_relevance_pseudo_gold(rankings: List[dict]) -> List[dict]:
    rows = []
    for row in rankings:
        candidates = []
        for match in row["baseline_ranking"]:
            candidates.append(
                {
                    "cti_id": match["matched_cti_id"],
                    "overlap_count": match["overlap_count"],
                    "jaccard_score": match["jaccard_score"],
                    "weighted_jaccard_score": match["weighted_jaccard_score"],
                    "overlapping_ttps": match["overlapping_ttps"],
                    "cti_ttp_count": len(match["cti_ttps"]),
                }
            )

        candidates.sort(
            key=lambda item: (
                item["overlap_count"],
                item["jaccard_score"],
                item["weighted_jaccard_score"],
                -item["cti_ttp_count"],
            ),
            reverse=True,
        )

        rows.append(
            {
                "log_id": row["log_id"],
                "gold_log_ttps": row["gold_log_ttps"],
                "primary_relevant_cti_id": candidates[0]["cti_id"] if candidates else None,
                "relevant_cti_ids": [item["cti_id"] for item in candidates],
                "relevant_candidates": candidates,
                "label_source": "pseudo_gold_derived_from_gold_ttp_overlap",
                "relevance_rule": "A CTI is relevant if its TTP set overlaps at least one gold log TTP.",
                "primary_selection_rule": "Sort by overlap_count desc, jaccard_score desc, weighted_jaccard_score desc, cti_ttp_count asc.",
            }
        )
    return rows


def write_json(path: Path, data: object) -> None:
    with path.open("w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)


def write_jsonl(path: Path, rows: List[dict]) -> None:
    with path.open("w", encoding="utf-8") as f:
        for row in rows:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")


def write_metrics_csv(path: Path, rows: List[dict]) -> None:
    with path.open("w", encoding="utf-8", newline="") as f:
        fieldnames = ["method", "hit_definition", "k", "evaluated_logs", "hits", "hit_rate"]
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def main() -> None:
    parser = argparse.ArgumentParser(description="Rank CTI matches with baseline and MITRE tactic weighted Jaccard.")
    parser.add_argument("--cti-path", type=Path, default=DEFAULT_CTI_PATH)
    parser.add_argument("--log-gold-path", type=Path, default=DEFAULT_LOG_GOLD_PATH)
    parser.add_argument("--relevance-gold-path", type=Path, default=DEFAULT_RELEVANCE_GOLD_PATH)
    parser.add_argument("--attack-path", type=Path, default=DEFAULT_ATTACK_PATH)
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    args = parser.parse_args()

    cti_db = load_cti_db(args.cti_path)
    logs = load_log_gold(args.log_gold_path)
    relevance_gold = load_relevance_gold(args.relevance_gold_path)
    weights = load_ttp_weights(args.attack_path)

    args.out_dir.mkdir(parents=True, exist_ok=True)
    rankings = build_rankings(logs, cti_db, weights)

    baseline = split_rankings(rankings, "baseline_ranking")
    weighted = split_rankings(rankings, "weighted_ranking")
    metrics = topk_metrics(rankings, "baseline_ranking") + topk_metrics(rankings, "weighted_ranking")
    relevance_metrics = (
        topk_relevance_metrics(rankings, relevance_gold, "baseline_ranking")
        + topk_relevance_metrics(rankings, relevance_gold, "weighted_ranking")
    )
    relevance_pseudo_gold = build_relevance_pseudo_gold(rankings)

    write_json(args.out_dir / "baseline_jaccard_rankings.json", baseline)
    write_json(args.out_dir / "weighted_jaccard_rankings.json", weighted)
    write_json(args.out_dir / "comparison_rankings.json", rankings)
    write_jsonl(args.out_dir / "log_cti_relevance_pseudo_gold.jsonl", relevance_pseudo_gold)
    write_metrics_csv(args.out_dir / "topk_hit_rate.csv", metrics)
    write_metrics_csv(args.out_dir / "topk_relevance_hit_rate.csv", relevance_metrics)

    print(f"[OK] loaded {len(logs)} gold logs and {len(cti_db)} CTI docs")
    print(f"[OK] wrote rankings and metrics -> {args.out_dir}")
    for row in metrics:
        print(
            f"{row['method']:<18} Top-{row['k']} hit rate = "
            f"{row['hit_rate']:.3f} ({row['hits']}/{row['evaluated_logs']})"
        )
    if relevance_metrics:
        print("[OK] relevance gold evaluation")
        for row in relevance_metrics:
            print(
                f"{row['method']:<18} Top-{row['k']} relevance hit rate = "
                f"{row['hit_rate']:.3f} ({row['hits']}/{row['evaluated_logs']})"
            )


if __name__ == "__main__":
    main()
