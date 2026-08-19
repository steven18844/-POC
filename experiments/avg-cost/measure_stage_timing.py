#!/usr/bin/env python3
"""Measure stage-level wall-clock timing for selected CTI and LOG pipelines."""

import argparse
import csv
import json
import os
import statistics
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Dict, Iterable, List, Set

import faiss
from sentence_transformers import SentenceTransformer

ROOT = Path(__file__).resolve().parents[2]
os.chdir(ROOT)
sys.path.insert(0, str(ROOT / "experiments/ablation/scripts"))

import run_full_pipeline_model_comparison as base


BUNDLE = ROOT / "experiments/abaltion2"
OUT_DIR = Path(__file__).resolve().parent

SCOPE_BY_DATASET = {
    "cti": {
        "avg_basis": "per CTI document",
        "experiment_quantity": "50 CTI documents",
        "data_time_range": "publication years 2020-2026",
        "coverage_duration": "7 publication years (inclusive)",
    },
    "log_openssh": {
        "avg_basis": "per 50-line window",
        "experiment_quantity": "10 windows / 500 raw and pipeline records",
        "data_time_range": "Dec 10 06:55:46-Dec 10 09:12:37 (year and timezone unavailable)",
        "coverage_duration": "02:16:51",
    },
    "log_windows": {
        "avg_basis": "per 50-raw-line window",
        "experiment_quantity": "10 windows / 500 raw lines / 110 pipeline records",
        "data_time_range": "2026-05-27 01:00:27-2026-05-27 02:21:24 (timezone unavailable)",
        "coverage_duration": "01:20:57",
    },
    "log_web": {
        "avg_basis": "per 50-line window",
        "experiment_quantity": "10 windows / 500 raw and pipeline records",
        "data_time_range": "2026-06-02 00:00:10-2026-06-02 00:58:23 UTC",
        "coverage_duration": "00:58:13",
    },
}


def read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="ignore")


def load_json(path: Path):
    return json.loads(read_text(path))


def load_jsonl(path: Path) -> List[dict]:
    rows = []
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                rows.append(json.loads(line))
    return rows


def load_gold(path: Path) -> Dict[str, Set[str]]:
    gold = {}
    for obj in load_jsonl(path):
        gold[str(obj["id"])] = {base.clean_ttp(tid) for tid in obj.get("gold_ttps", []) if base.clean_ttp(tid)}
    return gold


def format_hints(items: Iterable[dict]) -> str:
    lines = []
    for item in items or []:
        if isinstance(item, dict):
            lines.append(f"- {item.get('description', 'N/A')}")
        else:
            lines.append(f"- {item}")
    return "\n".join(lines) if lines else "None."


class Timer:
    def __init__(self):
        self.stage_values = defaultdict(list)
        self.full_values = defaultdict(list)

    def call_json(self, dataset: str, stage: str, model: str, prompt: str, num_predict: int) -> dict:
        print(f"[timing] {dataset} {stage} start", flush=True)
        start = time.perf_counter()
        try:
            return base.call_json(model, prompt, num_predict=num_predict)
        finally:
            elapsed = time.perf_counter() - start
            self.stage_values[(dataset, stage)].append(elapsed)
            print(f"[timing] {dataset} {stage} done {elapsed:.3f}s", flush=True)

    def stage_block(self, dataset: str, stage: str):
        return StageBlock(self, dataset, stage)

    def full_block(self, dataset: str):
        return FullBlock(self, dataset)


class StageBlock:
    def __init__(self, timer: Timer, dataset: str, stage: str):
        self.timer = timer
        self.dataset = dataset
        self.stage = stage

    def __enter__(self):
        self.start = time.perf_counter()
        return self

    def __exit__(self, exc_type, exc, tb):
        self.timer.stage_values[(self.dataset, self.stage)].append(time.perf_counter() - self.start)


class FullBlock:
    def __init__(self, timer: Timer, dataset: str):
        self.timer = timer
        self.dataset = dataset

    def __enter__(self):
        self.start = time.perf_counter()
        return self

    def __exit__(self, exc_type, exc, tb):
        self.timer.full_values[self.dataset].append(time.perf_counter() - self.start)


def summarize_values(values: List[float]) -> dict:
    if not values:
        return {"calls": 0, "avg_sec": 0.0, "median_sec": 0.0, "total_sec": 0.0}
    return {
        "calls": len(values),
        "avg_sec": sum(values) / len(values),
        "median_sec": statistics.median(values),
        "total_sec": sum(values),
    }


def add_scope(dataset: str, row: dict) -> dict:
    return {**row, **SCOPE_BY_DATASET[dataset]}


def aggregate_candidates(per_action: List[dict], top_n: int = 10):
    counter = Counter()
    for row in per_action:
        for tid, count in row.get("vote", {}).items():
            counter[tid] += count
    ranked = counter.most_common(top_n)
    return [tid for tid, _ in ranked]


def validate_timed(timer: Timer, dataset: str, model: str, prompt_header: str, label: str, evidence: str, candidates: List[str], id2name: Dict[str, str]) -> List[dict]:
    if not evidence or not candidates:
        return []
    cand_lines = "\n".join(f"- {tid} ({id2name.get(tid, 'Unknown')})" for tid in candidates)
    prompt = f"{prompt_header}\n### {label} ###\n{evidence}\n\n### Candidate List ###\n{cand_lines}\n"
    obj = timer.call_json(dataset, "validator", model, prompt, num_predict=1024)
    final = obj.get("final_ttp_list", [])
    return final if isinstance(final, list) else []


def cti_document_indices(scope: str, articles: Dict[int, dict]) -> List[int]:
    if scope == "gold50":
        gold = load_gold(BUNDLE / "cti/gold/cti_aligned25_gold.jsonl")
        return [int(key) for key in gold.keys()]
    if scope == "all":
        return sorted(articles.keys())
    raise ValueError(f"unsupported CTI scope: {scope}")


def run_cti(timer: Timer, model: str, index, meta, embedder, id2name, scope: str, limit: int | None) -> None:
    dataset = "cti"
    articles = base.load_jsonl_by_index(ROOT / "data/cti_article.jsonl")
    doc_ids = cti_document_indices(scope, articles)
    if limit is not None:
        doc_ids = doc_ids[:limit]
    SCOPE_BY_DATASET[dataset] = {
        **SCOPE_BY_DATASET[dataset],
        "experiment_quantity": f"{len(doc_ids)} CTI documents",
    }
    extractor_prompt = read_text(BUNDLE / "cti/prompts/extractor_prompt.txt")
    validator_prompt = read_text(BUNDLE / "cti/prompts/validator_prompt.txt")
    for doc_id in doc_ids:
        print(f"[timing] cti item={doc_id}", flush=True)
        with timer.full_block(dataset):
            content = str(articles[doc_id].get("content") or "")
            try:
                obj = timer.call_json(dataset, "extractor", model, extractor_prompt.format(text=content), num_predict=2048)
            except Exception as exc:
                print(f"[timing] cti item={doc_id} extractor failed: {exc}", flush=True)
                obj = {}
            actions = obj.get("actions", [])
            if not isinstance(actions, list):
                actions = []
            actions = [str(action).strip() for action in actions if str(action).strip()]
            per_action = []
            with timer.stage_block(dataset, "candidate_search"):
                for action_idx, action_text in enumerate(actions, start=1):
                    masked = base.mask_entities(action_text)
                    top_k = base.search(index, meta, embedder, masked, top_k=5)
                    vote = dict(Counter(base.clean_ttp(item.get("technique_id")) for item in top_k if base.clean_ttp(item.get("technique_id"))))
                    per_action.append({"action_idx": action_idx, "vote": vote})
                candidates = aggregate_candidates(per_action, top_n=10)
            validate_timed(timer, dataset, model, validator_prompt, "CTI Evidence", content, candidates, id2name)


def run_log_dataset(
    timer: Timer,
    dataset: str,
    model: str,
    index,
    meta,
    embedder,
    id2name,
    wazuh_path: Path,
    gold_path: Path,
    translator_prompt_path: Path,
    extractor_prompt_path: Path,
    validator_prompt_path: Path,
) -> None:
    gold = load_gold(gold_path)
    batches = {int(obj["batch_id"]): obj for obj in load_json(wazuh_path)}
    translator_prompt = read_text(translator_prompt_path)
    extractor_prompt = read_text(extractor_prompt_path)
    validator_prompt = read_text(validator_prompt_path)
    for batch_id in [int(key) for key in gold.keys()]:
        print(f"[timing] {dataset} batch={batch_id}", flush=True)
        with timer.full_block(dataset):
            batch = batches[batch_id]
            logs = "\n".join(batch.get("input_logs", []))
            hints = format_hints(batch.get("wazuh_analysis", []))
            try:
                translated = timer.call_json(dataset, "translator", model, translator_prompt.format(logs=logs, hints=hints), num_predict=1536)
            except Exception:
                translated = {}
            context = str(translated.get("context") or "")
            try:
                extracted = timer.call_json(dataset, "extractor", model, extractor_prompt.format(context=context), num_predict=1536)
            except Exception:
                extracted = {}
            actions = extracted.get("actions", [])
            if not isinstance(actions, list):
                actions = []
            actions = [str(action).strip() for action in actions if str(action).strip()]
            per_action = []
            with timer.stage_block(dataset, "candidate_search"):
                for action_idx, action_text in enumerate(actions, start=1):
                    masked = base.mask_log_entities_safe(action_text)
                    top_k = base.search(index, meta, embedder, masked, top_k=5)
                    vote = dict(Counter(base.clean_ttp(item.get("technique_id")) for item in top_k if base.clean_ttp(item.get("technique_id"))))
                    per_action.append({"action_idx": action_idx, "vote": vote})
                candidates = aggregate_candidates(per_action, top_n=10)
            validate_timed(timer, dataset, model, validator_prompt, "Log Narrative", context, candidates, id2name)


def main() -> None:
    parser = argparse.ArgumentParser(description="Measure stage timing for selected CTI/LOG pipelines.")
    parser.add_argument("--model", default="llama3.1:8b")
    parser.add_argument("--datasets", default="cti,log_openssh,log_windows,log_web")
    parser.add_argument(
        "--cti-scope",
        choices=["gold50", "all"],
        default="gold50",
        help="CTI timing scope: original 50-document gold sample or every document in data/cti_article.jsonl.",
    )
    parser.add_argument("--cti-limit", type=int, default=None, help="Optional CTI document limit for smoke tests.")
    args = parser.parse_args()

    timer = Timer()
    index = faiss.read_index(str(base.INDEX_PATH))
    meta = base.load_meta()
    embedder = SentenceTransformer(base.EMBED_MODEL_NAME)
    id2name = base.load_technique_meta()
    datasets = {item.strip() for item in args.datasets.split(",") if item.strip()}

    if "cti" in datasets:
        run_cti(timer, args.model, index, meta, embedder, id2name, args.cti_scope, args.cti_limit)
    if "log_openssh" in datasets:
        run_log_dataset(
            timer,
            "log_openssh",
            args.model,
            index,
            meta,
            embedder,
            id2name,
            ROOT / "src/LOG/wazuh_analysis_result.json",
            BUNDLE / "log_openssh/gold/log_gold.jsonl",
            BUNDLE / "log_openssh/prompts/mild_translator_prompt.txt",
            BUNDLE / "log_openssh/prompts/mild_action_extractor_prompt.txt",
            BUNDLE / "log_openssh/prompts/mild_validator_prompt.txt",
        )
    if "log_windows" in datasets:
        run_log_dataset(
            timer,
            "log_windows",
            args.model,
            index,
            meta,
            embedder,
            id2name,
            BUNDLE / "log_windows/source/windows_wazuh_preview.json",
            BUNDLE / "log_windows/gold/windows_log_gold_preview.jsonl",
            BUNDLE / "log_windows/prompts/windows_translator_prompt.txt",
            BUNDLE / "log_windows/prompts/windows_action_extractor_prompt.txt",
            BUNDLE / "log_windows/prompts/windows_validator_prompt.txt",
        )
    if "log_web" in datasets:
        run_log_dataset(
            timer,
            "log_web",
            args.model,
            index,
            meta,
            embedder,
            id2name,
            BUNDLE / "log_web/source/web_access_wazuh_preview.json",
            BUNDLE / "log_web/gold/web_access_gold_preview.jsonl",
            BUNDLE / "log_web/prompts/web_translator_prompt.txt",
            BUNDLE / "log_web/prompts/web_action_extractor_prompt.txt",
            BUNDLE / "log_web/prompts/web_validator_prompt.txt",
        )

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    rows = []
    for (dataset, stage), values in sorted(timer.stage_values.items()):
        rows.append(add_scope(dataset, {"dataset": dataset, "stage": stage, **summarize_values(values)}))
    for dataset in sorted({key[0] for key in timer.stage_values.keys()}):
        full_stats = summarize_values(timer.full_values.get(dataset, []))
        rows.append(add_scope(dataset, {"dataset": dataset, "stage": "full_pipeline_wall", **full_stats}))
        stage_total = sum(sum(values) for (ds, _), values in timer.stage_values.items() if ds == dataset)
        rows.append(
            add_scope(
                dataset,
                {
                    "dataset": dataset,
                    "stage": "full_pipeline_stage_sum",
                    "calls": 1,
                    "avg_sec": stage_total,
                    "median_sec": stage_total,
                    "total_sec": stage_total,
                },
            )
        )

    out_csv = OUT_DIR / "stage_timing_measured.csv"
    with out_csv.open("w", encoding="utf-8", newline="") as f:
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
            ],
        )
        writer.writeheader()
        writer.writerows(rows)
    out_json = OUT_DIR / "stage_timing_measured.json"
    out_json.write_text(json.dumps(rows, ensure_ascii=False, indent=2), encoding="utf-8")
    print(out_csv)
    for row in rows:
        print(
            f"{row['dataset']},{row['stage']},calls={row['calls']},"
            f"avg={row['avg_sec']:.3f}s,total={row['total_sec']:.3f}s",
            flush=True,
        )


if __name__ == "__main__":
    main()
