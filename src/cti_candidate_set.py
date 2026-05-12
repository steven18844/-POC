# step2_aggregate_doc_votes.py
import json
from pathlib import Path
from collections import defaultdict, Counter

# =========================
# 檔案路徑
# =========================
IN_PATH = Path("./cti_action_candidates.jsonl")
OUT_PATH = Path("./cti_candidates_set.jsonl")

TOP_N = 10  # doc-level 取前幾個 technique


def load_processed_docs(out_path: Path) -> set:
    """
    讀取既有 cti_candidates_set.jsonl，回傳已聚合過的 doc_id。
    讓腳本重跑時只 append 新文件，不覆蓋舊資料。
    """
    processed = set()
    if not out_path.exists():
        return processed

    with out_path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            doc_id = obj.get("doc_id")
            if doc_id is not None:
                processed.add(doc_id)

    return processed


def main():
    if not IN_PATH.exists():
        raise FileNotFoundError(f"找不到輸入檔：{IN_PATH}")

    processed_docs = load_processed_docs(OUT_PATH)
    print(f"[Resume] existing processed documents = {len(processed_docs)}")

    # doc_id -> Counter({technique_id: score})
    doc_votes = defaultdict(Counter)

    # =========================
    # 1) 讀 action-level candidates，累加 vote
    # =========================
    with IN_PATH.open("r", encoding="utf-8") as f:
        for line in f:
            obj = json.loads(line)

            doc_id = obj["doc_id"]
            if doc_id in processed_docs:
                continue

            vote = obj.get("vote", {})

            for tech_id, cnt in vote.items():
                doc_votes[doc_id][tech_id] += cnt

    # =========================
    # 2) 輸出「精簡版」doc-level 結果
    # =========================
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)

    with OUT_PATH.open("a", encoding="utf-8") as w:
        for doc_id, counter in doc_votes.items():
            ranked = counter.most_common()

            rec = {
                "doc_id": doc_id,
                "technique_scores": {tech: score for tech, score in ranked},
                "ranked_techniques": [tech for tech, _ in ranked],
            }

            w.write(json.dumps(rec, ensure_ascii=False) + "\n")

    print(f"[OK] wrote concise doc-level candidates to: {OUT_PATH}")
    print(f"[OK] new documents processed: {len(doc_votes)}")
    print(f"[OK] skipped existing documents: {len(processed_docs)}")


if __name__ == "__main__":
    main()
