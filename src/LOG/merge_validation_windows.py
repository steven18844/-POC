import argparse
import json
from pathlib import Path
from typing import Any, Dict, List


CURRENT_DIR = Path(__file__).resolve().parent
INPUT_PATH = CURRENT_DIR / "log_validate_rank.jsonl"
OUT_PATH = CURRENT_DIR / "log_validate_merged.jsonl"


def load_rows(path: Path) -> List[Dict[str, Any]]:
    rows = []
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            rows.append(json.loads(line))
    return rows


def sort_key(row: Dict[str, Any]) -> tuple:
    start_line = row.get("start_line")
    if start_line is None:
        return (row.get("batch_id", 0),)
    return (start_line, row.get("end_line") or 0, row.get("batch_id", 0))


def merge_ttp_lists(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    merged = {}
    for row in rows:
        batch_id = row.get("batch_id")
        for item in row.get("validated_ttp_list", []):
            tid = item.get("technique_id")
            if not tid:
                continue
            reason = item.get("reason", "")
            if tid not in merged:
                merged[tid] = {
                    "technique_id": tid,
                    "reasons": [],
                    "source_batches": [],
                }
            if reason and reason not in merged[tid]["reasons"]:
                merged[tid]["reasons"].append(reason)
            if batch_id not in merged[tid]["source_batches"]:
                merged[tid]["source_batches"].append(batch_id)
    return list(merged.values())


def window_members(rows: List[Dict[str, Any]], index: int, span: int) -> List[Dict[str, Any]]:
    half = span // 2
    start = max(0, index - half)
    end = min(len(rows), start + span)
    start = max(0, end - span)
    return rows[start:end]


def main():
    parser = argparse.ArgumentParser(
        description="Merge validated TTPs from neighboring overlapped log windows."
    )
    parser.add_argument("--input", type=Path, default=INPUT_PATH)
    parser.add_argument("--output", type=Path, default=OUT_PATH)
    parser.add_argument(
        "--span",
        type=int,
        default=3,
        choices=[2, 3],
        help="每次取幾個相鄰區塊做聯集，建議 2 或 3。",
    )
    args = parser.parse_args()

    if not args.input.exists():
        raise FileNotFoundError(f"找不到輸入檔：{args.input}")

    rows = sorted(load_rows(args.input), key=sort_key)
    args.output.parent.mkdir(parents=True, exist_ok=True)

    with args.output.open("w", encoding="utf-8") as w:
        for idx, row in enumerate(rows):
            members = window_members(rows, idx, args.span)
            start_lines = [m.get("start_line") for m in members if m.get("start_line") is not None]
            end_lines = [m.get("end_line") for m in members if m.get("end_line") is not None]
            rec = {
                "anchor_batch_id": row.get("batch_id"),
                "member_batch_ids": [m.get("batch_id") for m in members],
                "start_line": min(start_lines) if start_lines else None,
                "end_line": max(end_lines) if end_lines else None,
                "merged_ttp_list": merge_ttp_lists(members),
            }
            w.write(json.dumps(rec, ensure_ascii=False) + "\n")

    print(f"✅ merged {len(rows)} validation windows -> {args.output}")


if __name__ == "__main__":
    main()
