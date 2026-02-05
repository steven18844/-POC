# sbert_build_index_fixed.py
"""
【寫死版本】SBERT + FAISS 建立 MITRE ATT&CK procedure 向量索引

你要做的事（白話）：
1) 把 MITRE ATT&CK knowledge base 裡「每一句 procedure」拿出來
2) 先做 entity masking（把名字、IOC 等雜訊遮掉，只留下行為語意）
3) 用 SBERT 把每句話變成一個向量（很多數字）
4) 用 FAISS 把全部向量建成「可快速查詢」的 index
5) 存成檔案，之後你 query 時就不用重算整個 KB

為什麼要存 meta.jsonl？
- FAISS 只存向量，不知道 technique_id
- 所以要用「向量的編號」回查 technique_id 與原文
"""

import json
from pathlib import Path
from typing import List, Dict, Any

import numpy as np
import faiss
from tqdm import tqdm
from sentence_transformers import SentenceTransformer

from stix_knowledgebase import (
    load_stix_objects,
    build_attack_pattern_to_tid,
    extract_procedure_pairs,
)
from entity_masking import mask_entities


# =========================
# 0) 寫死你的實驗設定
# =========================

# 你固定使用的 STIX 檔案路徑（照你原本檔案的習慣）
STIX_PATH = "../data/cti/enterprise-attack/enterprise-attack.json"

# 向量庫輸出資料夾（建完後會產生 index.faiss / meta.jsonl / build_info.json）
OUT_DIR = Path("./vector_store_sbert")

# SBERT 模型：先用 MiniLM（快、輕、穩）
MODEL_NAME = "sentence-transformers/all-MiniLM-L12-v2"

# 一次丟幾句話去做 embedding（CPU 通常 32~128 都可）
BATCH_SIZE = 64


def build_embeddings(texts: List[str]) -> np.ndarray:
    """
    把一堆句子 → 一堆向量

    為什麼要 normalize_embeddings=True？
    - 我們希望用 cosine 相似度來比較句子語意
    - 如果向量都正規化成長度 1：
        cosine(query, x) = dot(query, x)
      這樣 FAISS 就能用 IndexFlatIP（內積）直接做 cosine 檢索
    """
    model = SentenceTransformer(MODEL_NAME)

    emb = model.encode(
        texts,
        batch_size=BATCH_SIZE,
        show_progress_bar=True,
        convert_to_numpy=True,
        normalize_embeddings=True,
    )

    # FAISS 常用 float32，避免型別不合導致錯誤
    return emb.astype("float32")


def main():
    # 1) 建立輸出資料夾
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    # 2) 讀取 STIX objects
    objects = load_stix_objects(STIX_PATH)

    # 3) 建立 attack-pattern STIX ID → Technique ID (Txxxx) 的 mapping
    #    因為 relationship.target_ref 指的是 attack-pattern--UUID
    ap_to_tid = build_attack_pattern_to_tid(objects)

    # 4) 從 relationship.description 抽出 procedure 文本
    #    並把 target_ref 對到 technique_id
    records = extract_procedure_pairs(objects, ap_to_tid)

    print(f"[KB] total procedure records: {len(records)}")

    # 5) 逐筆做 masking，建立兩個清單：
    #    - masked_texts：要拿去 embedding 的乾淨句子
    #    - meta：用來把 FAISS 的向量編號對回 technique_id / 原文
    masked_texts: List[str] = []
    meta: List[Dict[str, Any]] = []

    for r in tqdm(records, desc="Masking procedures"):
        # 把句子內多餘空白整理掉（避免空白噪音）
        original = " ".join(r.procedure.split())

        # 這一步超關鍵：
        # - 移除 Citation
        # - 拆 MITRE markdown link
        # - 遮 URL/HASH/IP/CVE
        # - 遮 actor/malware/tool
        # 目的：讓 embedding 學「行為」而不是「名字」
        masked = mask_entities(original)

        masked_texts.append(masked)

        meta.append({
            "technique_id": r.technique_id,
            "technique_stix_id": r.technique_stix_id,
            "procedure_original": original,
            "procedure_masked": masked,
        })

    # 6) 對全部 masked procedures 做 SBERT embedding
    vectors = build_embeddings(masked_texts)

    # 7) 建 FAISS index（cosine via inner product）
    dim = vectors.shape[1]
    index = faiss.IndexFlatIP(dim)
    index.add(vectors)

    # 8) 存檔：FAISS index
    faiss.write_index(index, str(OUT_DIR / "index.faiss"))

    # 9) 存檔：metadata（JSONL 一行一筆，讀寫方便）
    with (OUT_DIR / "meta.jsonl").open("w", encoding="utf-8") as f:
        for row in meta:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")

    # 10) 存檔：建置資訊（方便你之後寫論文/重現）
    with (OUT_DIR / "build_info.json").open("w", encoding="utf-8") as f:
        json.dump({
            "model_name": MODEL_NAME,
            "batch_size": BATCH_SIZE,
            "vector_dim": int(dim),
            "count": int(vectors.shape[0]),
            "faiss_index": "IndexFlatIP (cosine via normalized embeddings)",
            "stix_path": STIX_PATH,
        }, f, ensure_ascii=False, indent=2)

    print(f"[OK] Saved to: {OUT_DIR.resolve()}")
    print(f"[OK] vectors: {vectors.shape[0]} dim: {dim}")
    print("[OK] files:",
          (OUT_DIR / "index.faiss").name,
          (OUT_DIR / "meta.jsonl").name,
          (OUT_DIR / "build_info.json").name)


if __name__ == "__main__":
    main()
