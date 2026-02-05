# cti_actions_to_candidates.py
import json
from pathlib import Path
from typing import List, Dict, Any, Tuple
from collections import Counter

import numpy as np
import faiss
from sentence_transformers import SentenceTransformer

from entity_masking import mask_entities

# =========================
# 0) 跟 sbert_query_fixed.py 對齊的寫死設定
# =========================
STORE_DIR = Path("./vector_store_sbert")
INDEX_PATH = STORE_DIR / "index.faiss"
META_PATH = STORE_DIR / "meta.jsonl"

MODEL_NAME = "sentence-transformers/all-MiniLM-L12-v2"  # 必須跟你建索引時同一個 :contentReference[oaicite:1]{index=1}
TOP_K = 5

# 讀取 Extractor 的輸出（你現在是 src/cti_actions.jsonl）
ACTIONS_PATH = Path("./cti_actions.jsonl")

# 輸出：每個 action 一筆候選結果（JSONL）
OUT_PATH = Path("./cti_action_candidates.jsonl")


def load_meta(meta_path: Path) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    with meta_path.open("r", encoding="utf-8") as f:
        for line in f:
            rows.append(json.loads(line))
    return rows


def encode_query(model: SentenceTransformer, text: str) -> np.ndarray:
    vec = model.encode(
        [text],
        convert_to_numpy=True,
        normalize_embeddings=True,
    ).astype("float32")
    return vec


def search_topk(
    index: faiss.Index,
    meta: List[Dict[str, Any]],
    query_vec: np.ndarray,
    top_k: int,
) -> List[Tuple[float, Dict[str, Any]]]:
    scores, ids = index.search(query_vec, top_k)
    results: List[Tuple[float, Dict[str, Any]]] = []
    for idx, score in zip(ids[0], scores[0]):
        row = meta[int(idx)]
        results.append((float(score), row))
    return results


def iter_actions(actions_jsonl: Path):
    """
    從 cti_actions.jsonl 讀出 actions。
    一行是一個 paragraph 記錄：
      {id, paragraph, actions, stats?}
    我們把 actions 展平輸出成 (doc_id, action_idx, action_text)
    """
    with actions_jsonl.open("r", encoding="utf-8") as f:
        for line in f:
            obj = json.loads(line)
            doc_id = obj.get("id")
            actions = obj.get("actions", [])
            for i, a in enumerate(actions, start=1):
                a = (a or "").strip()
                if not a:
                    continue
                yield doc_id, i, a


def main():
    # 1) 基本檢查
    if not INDEX_PATH.exists():
        raise FileNotFoundError(f"找不到 {INDEX_PATH}，請確認你已經成功 build index。")
    if not META_PATH.exists():
        raise FileNotFoundError(f"找不到 {META_PATH}，請確認你已經成功輸出 meta.jsonl。")
    if not ACTIONS_PATH.exists():
        raise FileNotFoundError(f"找不到 {ACTIONS_PATH}，請確認你已經成功產生 cti_actions.jsonl。")

    # 2) 載入 index + meta + SBERT
    print(f"[Load] index: {INDEX_PATH}")
    index = faiss.read_index(str(INDEX_PATH))
    meta = load_meta(META_PATH)

    print(f"[Load] SBERT model: {MODEL_NAME}")
    model = SentenceTransformer(MODEL_NAME)

    # 3) 逐 action 做：mask → embed → faiss top-k → vote → 寫檔
    total = 0
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)

    with OUT_PATH.open("w", encoding="utf-8") as w:
        for doc_id, action_idx, action_text in iter_actions(ACTIONS_PATH):
            total += 1
            action_masked = mask_entities(action_text)

            qv = encode_query(model, action_masked)
            results = search_topk(index, meta, qv, TOP_K)

            # vote：跟 sbert_query_fixed.py 一樣，對 top-k 的 technique_id 做 Counter :contentReference[oaicite:2]{index=2}
            tech_counter = Counter([row["technique_id"] for _, row in results])

            top_k_out = []
            for rank, (score, row) in enumerate(results, start=1):
                top_k_out.append({
                    "rank": rank,
                    "score": score,
                    "technique_id": row["technique_id"],
                    "procedure_masked": row.get("procedure_masked", "")[:300],  # 截短方便看
                })

            rec = {
                "doc_id": doc_id,
                "action_idx": action_idx,
                "action_text": action_text,
                "action_masked": action_masked,
                "top_k": top_k_out,
                "vote": dict(tech_counter),
            }

            w.write(json.dumps(rec, ensure_ascii=False) + "\n")

            # 進度提示：大量資料時你會需要「知道跑到哪」
            if total % 10 == 0:
                print(f"[Progress] processed actions = {total}")

    print(f"[OK] wrote: {OUT_PATH}")
    print(f"[OK] total actions processed: {total}")


if __name__ == "__main__":
    main()
