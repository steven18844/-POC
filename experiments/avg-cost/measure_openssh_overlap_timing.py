#!/usr/bin/env python3
"""Measure OpenSSH pipeline timing with 50-line, 25-line-stride windows."""

import argparse
import csv
import json
import os
import statistics
import sys
import time
from collections import Counter
from pathlib import Path

import faiss
from sentence_transformers import SentenceTransformer


ROOT = Path(__file__).resolve().parents[2]
os.chdir(ROOT)
sys.path.insert(0, str(ROOT / "experiments/ablation/scripts"))

import run_full_pipeline_model_comparison as base  # noqa: E402


OUT_DIR = Path(__file__).resolve().parent
SOURCE_PATH = ROOT / "data/OpenSSH_2k.log"
BASE_WINDOWS_PATH = ROOT / "src/LOG/wazuh_analysis_result.json"
PROMPT_DIR = ROOT / "experiments/abaltion2/log_openssh/prompts"
WINDOW_SIZE = 50
STRIDE_SIZE = 25
SOURCE_LINE_COUNT = 500
DEFAULT_OLLAMA_URL = os.getenv("OLLAMA_URL", "http://127.0.0.1:11434/api/chat")
TRANSLATOR_NUM_PREDICT = 3072
EXTRACTOR_NUM_PREDICT = 1536
VALIDATOR_NUM_PREDICT = 1024


def read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="ignore")


def load_existing_rows(path: Path) -> list[dict]:
    if not path.exists():
        return []
    with path.open("r", encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def append_jsonl(path: Path, row: dict) -> None:
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(row, ensure_ascii=False) + "\n")


def format_hints(items: list[dict]) -> str:
    descriptions = []
    for item in items:
        description = str(item.get("description") or "").strip()
        if description and description not in descriptions:
            descriptions.append(description)
    return "\n".join(f"- {description}" for description in descriptions) or "None."


def hints_for_window(base_windows: list[dict], start_zero_based: int, end_exclusive: int) -> list[dict]:
    hints = []
    for index, row in enumerate(base_windows):
        base_start = index * WINDOW_SIZE
        base_end = base_start + WINDOW_SIZE
        if start_zero_based < base_end and end_exclusive > base_start:
            hints.extend(row.get("wazuh_analysis", []))
    return hints


def timed_json(model: str, prompt: str, num_predict: int) -> tuple[dict, float]:
    start = time.perf_counter()
    result = base.call_json(model, prompt, num_predict=num_predict)
    return result, time.perf_counter() - start


def summarize(values: list[float]) -> tuple[float, float, float]:
    return statistics.mean(values), statistics.median(values), sum(values)


def write_summary(detail_rows: list[dict], path: Path) -> None:
    stage_fields = [
        ("translator", "translator_sec"),
        ("extractor", "extractor_sec"),
        ("validator", "validator_sec"),
        ("candidate_search", "candidate_search_sec"),
        ("llm_stage_sum", "llm_stage_sum_sec"),
        ("full_pipeline_wall", "full_pipeline_wall_sec"),
    ]
    rows = []
    for stage, field in stage_fields:
        values = [float(row[field]) for row in detail_rows]
        avg_sec, median_sec, total_sec = summarize(values)
        rows.append(
            {
                "dataset": "log_openssh_overlap",
                "stage": stage,
                "calls": len(values),
                "avg_sec": f"{avg_sec:.6f}",
                "median_sec": f"{median_sec:.6f}",
                "total_sec": f"{total_sec:.6f}",
                "avg_basis": "per 50-line window",
                "experiment_quantity": "19 windows / 500 unique source lines / 950 processed line instances",
                "window_config": "window_size=50; stride=25; overlap=25 lines (50%)",
                "generation_limits": (
                    f"translator={TRANSLATOR_NUM_PREDICT}; "
                    f"extractor={EXTRACTOR_NUM_PREDICT}; validator={VALIDATOR_NUM_PREDICT}"
                ),
                "data_time_range": "Dec 10 06:55:46-Dec 10 09:12:37 (year and timezone unavailable)",
                "coverage_duration": "02:16:51",
            }
        )

    with path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", default="llama3.1:8b")
    parser.add_argument("--ollama-url", default=DEFAULT_OLLAMA_URL)
    parser.add_argument("--reset", action="store_true", help="discard prior partial results")
    args = parser.parse_args()
    base.OLLAMA_URL = args.ollama_url

    detail_path = OUT_DIR / "openssh_overlap_timing_detail.jsonl"
    summary_path = OUT_DIR / "openssh_overlap_timing.csv"
    if args.reset:
        detail_path.unlink(missing_ok=True)
        summary_path.unlink(missing_ok=True)

    source_lines = read_text(SOURCE_PATH).splitlines()[:SOURCE_LINE_COUNT]
    starts = list(range(0, SOURCE_LINE_COUNT - WINDOW_SIZE + 1, STRIDE_SIZE))
    if len(source_lines) != SOURCE_LINE_COUNT or len(starts) != 19:
        raise RuntimeError("expected 500 source lines and 19 complete overlap windows")

    base_windows = json.loads(read_text(BASE_WINDOWS_PATH))
    translator_prompt = read_text(PROMPT_DIR / "mild_translator_prompt.txt")
    extractor_prompt = read_text(PROMPT_DIR / "mild_action_extractor_prompt.txt")
    validator_prompt = read_text(PROMPT_DIR / "mild_validator_prompt.txt")

    index = faiss.read_index(str(base.INDEX_PATH))
    meta = base.load_meta()
    embedder = SentenceTransformer(base.EMBED_MODEL_NAME)
    id2name = base.load_technique_meta()

    existing = load_existing_rows(detail_path)
    completed = {int(row["window_id"]) for row in existing}

    for window_id, start in enumerate(starts, start=1):
        if window_id in completed:
            continue

        window_start = time.perf_counter()
        logs = source_lines[start : start + WINDOW_SIZE]
        hints = hints_for_window(base_windows, start, start + WINDOW_SIZE)

        translated, translator_sec = timed_json(
            args.model,
            translator_prompt.format(logs="\n".join(logs), hints=format_hints(hints)),
            num_predict=TRANSLATOR_NUM_PREDICT,
        )
        context = str(translated.get("context") or "")
        extracted, extractor_sec = timed_json(
            args.model,
            extractor_prompt.format(context=context),
            num_predict=EXTRACTOR_NUM_PREDICT,
        )
        actions = [str(action).strip() for action in extracted.get("actions", []) if str(action).strip()]

        search_start = time.perf_counter()
        votes = Counter()
        for action in actions:
            masked = base.mask_log_entities_safe(action)
            for candidate in base.search(index, meta, embedder, masked, top_k=5):
                technique_id = base.clean_ttp(candidate.get("technique_id"))
                if technique_id:
                    votes[technique_id] += 1
        candidates = [technique_id for technique_id, _ in votes.most_common(10)]
        candidate_search_sec = time.perf_counter() - search_start

        validator_start = time.perf_counter()
        base.validate(args.model, validator_prompt, "Log Narrative", context, candidates, id2name)
        validator_sec = time.perf_counter() - validator_start
        full_pipeline_wall_sec = time.perf_counter() - window_start

        row = {
            "window_id": window_id,
            "start_line": start + 1,
            "end_line": start + WINDOW_SIZE,
            "window_group": "base" if start % WINDOW_SIZE == 0 else "offset",
            "line_count": WINDOW_SIZE,
            "hint_count": len(hints),
            "action_count": len(actions),
            "candidate_count": len(candidates),
            "translator_sec": translator_sec,
            "extractor_sec": extractor_sec,
            "validator_sec": validator_sec,
            "candidate_search_sec": candidate_search_sec,
            "llm_stage_sum_sec": translator_sec + extractor_sec + validator_sec,
            "full_pipeline_wall_sec": full_pipeline_wall_sec,
        }
        append_jsonl(detail_path, row)
        print(
            f"window={window_id}/19 lines={row['start_line']}-{row['end_line']} "
            f"llm={row['llm_stage_sum_sec']:.3f}s wall={full_pipeline_wall_sec:.3f}s",
            flush=True,
        )

    detail_rows = load_existing_rows(detail_path)
    if len(detail_rows) != 19:
        raise RuntimeError(f"incomplete run: {len(detail_rows)}/19 windows")
    write_summary(detail_rows, summary_path)
    print(f"[OK] wrote {summary_path}")


if __name__ == "__main__":
    main()
