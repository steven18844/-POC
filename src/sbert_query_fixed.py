# sbert_query_fixed.py
"""
【寫死版本】用 SBERT + FAISS 查詢最相似的 MITRE ATT&CK procedures，回傳候選 technique

你現在已經有：
- vector_store_sbert/index.faiss   (向量索引)
- vector_store_sbert/meta.jsonl    (向量編號 -> technique/procedure 的對照表)

這支程式做的事（白話）：
1) 讀取 index.faiss 與 meta.jsonl
2) 你輸入一個「行為句」（最好是一句一行為）
3) 先做同樣的 entity masking（讓 query 跟 KB 端在同一語言分佈）
4) SBERT 把 query 變向量
5) FAISS 找 top-k 最像的 procedure 向量
6) 用回傳的 id 去 meta.jsonl 查出 technique_id，並印出結果

為什麼一定要做 masking？
- 因為 KB 端的 procedure 都已經被 mask_entities() 處理過
- 如果 query 不同樣處理，兩邊的文字分佈不同，相似度會飄，命中率下降
"""

import json
from pathlib import Path
from typing import List, Dict, Any, Tuple
from collections import Counter

import numpy as np
import faiss
from sentence_transformers import SentenceTransformer

from entity_masking import mask_entities


# =========================
# 0) 寫死你的實驗設定
# =========================

STORE_DIR = Path("./vector_store_sbert")  # 你建 index 的輸出資料夾
INDEX_PATH = STORE_DIR / "index.faiss"
META_PATH = STORE_DIR / "meta.jsonl"

MODEL_NAME = "sentence-transformers/all-MiniLM-L12-v2"  # 必須跟你建索引時同一個
TOP_K = 10  # 先用 10，看效果再調


def load_meta(meta_path: Path) -> List[Dict[str, Any]]:
    """
    讀 meta.jsonl（每行一筆 JSON）
    為什麼用 jsonl：
    - 一行一筆資料，寫入/讀取快
    - 不用一次把整份巨大 JSON 組起來（雖然你這份也還好）
    """
    rows: List[Dict[str, Any]] = []
    with meta_path.open("r", encoding="utf-8") as f:
        for line in f:
            rows.append(json.loads(line))
    return rows


def encode_query(model: SentenceTransformer, text: str) -> np.ndarray:
    """
    把 query 句子變成向量（float32）

    normalize_embeddings=True 的意義：
    - 讓向量長度 = 1
    - 這樣 FAISS 的內積（IndexFlatIP）就等同 cosine 相似度
    """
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
    """
    用 FAISS 搜 top-k
    回傳：[(score, meta_row), ...]
    """
    scores, ids = index.search(query_vec, top_k)
    results: List[Tuple[float, Dict[str, Any]]] = []

    for idx, score in zip(ids[0], scores[0]):
        row = meta[int(idx)]
        results.append((float(score), row))
    return results


def main():
    # 1) 基本檢查：檔案是否存在
    if not INDEX_PATH.exists():
        raise FileNotFoundError(f"找不到 {INDEX_PATH}，請確認你已經成功 build index。")
    if not META_PATH.exists():
        raise FileNotFoundError(f"找不到 {META_PATH}，請確認你已經成功輸出 meta.jsonl。")

    # 2) 載入 index + meta
    index = faiss.read_index(str(INDEX_PATH))
    meta = load_meta(META_PATH)

    # 3) 載入 SBERT 模型
    model = SentenceTransformer(MODEL_NAME)

    # 4) 讓你在 terminal 輸入 query（最直覺）
    print("請輸入一個『行為句』：")
    query = input("> ").strip()

    if not query:
        print("你沒有輸入任何字，結束。")
        return

    # 5) 先對 query 做 masking（關鍵）
    query_masked = mask_entities(query)

    # 6) 向量化 query
    qv = encode_query(model, query_masked)

    # 7) 查 top-k
    results = search_topk(index, meta, qv, TOP_K)

    # 8) 印出結果（你先用肉眼檢查：是不是在找「行為」）
    print("\n====================")
    print("Query (original):", query)
    print("Query (masked)  :", query_masked)
    print("====================\n")

    for rank, (score, row) in enumerate(results, start=1):
        print(f"#{rank:02d} score={score:.4f} technique={row['technique_id']}")
        print("procedure_masked :", row["procedure_masked"][:250])
        print()

    # 9) 進一步：把 top-k 的 technique 做投票（你之後會把這份 list 丟給 Validator）
    tech_counter = Counter([row["technique_id"] for _, row in results])
    print("=== Technique vote (top-k 聚合) ===")
    for tid, cnt in tech_counter.most_common():
        print(f"{tid}: {cnt}")
    print("==================================\n")


if __name__ == "__main__":
    main()
