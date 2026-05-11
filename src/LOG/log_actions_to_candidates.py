import json
import argparse
import sys
import os
import re
from pathlib import Path
from typing import List, Dict, Any, Tuple, Optional
from collections import Counter

import numpy as np
import faiss
from sentence_transformers import SentenceTransformer

# ==========================================
# 關鍵修正區 (路徑設定保持不變)
# ==========================================

# 1. 取得目前這支程式 (src/LOG/log_actions_to_candidates.py) 的絕對路徑
current_script_dir = Path(__file__).resolve().parent

# 2. 取得上一層資料夾 (src 的路徑)
project_root = current_script_dir.parent

# 3. 將 src 加入 Python 搜尋路徑
sys.path.append(str(project_root))

# 4. 將工作目錄切換回 src
print(f"🔄 Switching working directory to: {project_root}")
os.chdir(project_root)

# ==========================================
# 設定區
# ==========================================
STORE_DIR = Path("./vector_store_sbert") 
INDEX_PATH = STORE_DIR / "index.faiss"
META_PATH = STORE_DIR / "meta.jsonl"

MODEL_NAME = "sentence-transformers/all-MiniLM-L12-v2" 
TOP_K = 5

INPUT_PATH = current_script_dir / "log_context_action.jsonl"
OUT_PATH = current_script_dir / "log_action_candidates.jsonl"


# ==========================================
# [保留] 改進版：Log 專用安全 Masking 函式
# ==========================================
def mask_log_entities_safe(text: str) -> str:
    """
    更安全的 Log 實體泛化 (改進版)：
    1. Mask IP (IPv4)
    2. Mask Usernames (僅限無空格的字串，避免誤殺描述性文字)
    """
    # 1. Mask IP (標準 IPv4)
    text = re.sub(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', "<IP>", text)
    
    # 2. Mask Usernames (安全版 Regex)
    # 規則 A: user 'xxx'
    text = re.sub(r"\buser\s+'([^\s']+)'", "user '<USER>'", text, flags=re.IGNORECASE)
    # 規則 B: 'xxx' user
    text = re.sub(r"'([^\s']+)'\s+user", "'<USER>' user", text, flags=re.IGNORECASE)
    # 規則 C: login as 'xxx'
    text = re.sub(r"login\s+as\s+'([^\s']+)'", "login as '<USER>'", text, flags=re.IGNORECASE)
    
    return text


def load_meta(meta_path: Path) -> List[Dict[str, Any]]:
    rows = []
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
    results = []
    for idx, score in zip(ids[0], scores[0]):
        if idx < 0 or idx >= len(meta):
            continue
        row = meta[int(idx)]
        results.append((float(score), row))
    return results


def get_latest_batch_id(input_path: Path) -> Optional[int]:
    """快速讀取檔案，找出最後一筆資料的 batch_id"""
    if not input_path.exists():
        return None
    
    last_id = None
    with input_path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line: continue
            try:
                obj = json.loads(line)
                bid = obj.get("batch_id")
                if bid is not None:
                    last_id = bid
            except:
                pass
    return last_id


def iter_log_actions(input_path: Path, target_batch_id: int):
    """讀取 log_context_action.jsonl，只回傳指定 batch_id 的動作"""
    if not input_path.exists():
        return

    with input_path.open("r", encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            obj = json.loads(line)
            
            batch_id = obj.get("batch_id")
            if batch_id != target_batch_id:
                continue
            
            actions = obj.get("llm_actions", [])
            for i, action_text in enumerate(actions, start=1):
                action_text = (action_text or "").strip()
                if not action_text:
                    continue
                yield batch_id, i, action_text


def main():
    parser = argparse.ArgumentParser(description="Log Actions to TTP Candidates Mapper")
    parser.add_argument("--batch", type=int, help="指定 Batch ID (若不指定，預設處理最新一筆)")
    args = parser.parse_args()

    # 1. 檢查檔案
    if not INDEX_PATH.exists():
        raise FileNotFoundError(f"找不到 {INDEX_PATH}，請確認 vector_store_sbert 是否存在。")
    if not META_PATH.exists():
        raise FileNotFoundError(f"找不到 {META_PATH}。")
    if not INPUT_PATH.exists():
        raise FileNotFoundError(f"找不到 {INPUT_PATH}。")

    # 2. 決定 Batch ID
    target_id = args.batch
    if target_id is None:
        print("🔍 [Init] 未指定參數，正在偵測最新 Batch ID...")
        latest_id = get_latest_batch_id(INPUT_PATH)
        if latest_id is None:
            print("❌ 錯誤：輸入檔中找不到任何 Batch ID。")
            return
        target_id = latest_id
        print(f"⏩ [Mode] 自動鎖定最新資料 (Batch ID: {target_id})")
    else:
        print(f"🎯 [Mode] 使用者指定處理 (Batch ID: {target_id})")

    # 3. 載入資源
    print(f"[Load] index: {INDEX_PATH}")
    index = faiss.read_index(str(INDEX_PATH))
    meta = load_meta(META_PATH)

    print(f"[Load] SBERT model: {MODEL_NAME}")
    model = SentenceTransformer(MODEL_NAME)

    # 4. 開始處理
    total = 0
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)

    print(f"[Start] Processing Batch {target_id} from {INPUT_PATH}...")

    with OUT_PATH.open("a", encoding="utf-8") as w:
        for batch_id, action_idx, action_text in iter_log_actions(INPUT_PATH, target_batch_id=target_id):
            total += 1
            
            # Step A: Masking
            action_masked = mask_log_entities_safe(action_text)

            # Step B: Embedding
            qv = encode_query(model, action_masked)
            
            # Step C: Search
            results = search_topk(index, meta, qv, TOP_K)

            # Step D: Voting
            tech_counter = Counter([row["technique_id"] for _, row in results])

            top_k_out = []
            for rank, (score, row) in enumerate(results, start=1):
                top_k_out.append({
                    "rank": rank,
                    "score": score,
                    "technique_id": row["technique_id"],
                    # [修改] 已移除 technique_name
                    "procedure_masked": row.get("procedure_masked", "")[:300],
                })

            rec = {
                "batch_id": batch_id,
                "action_idx": action_idx,
                "action_text": action_text,
                "action_masked": action_masked,
                "top_k": top_k_out,
                "vote": dict(tech_counter),
            }

            w.write(json.dumps(rec, ensure_ascii=False) + "\n")

    if total == 0:
        print(f"⚠️ [Warning] Batch {target_id} 沒有找到任何 action 資料。")
    else:
        print(f"✅ [Done] 已處理 {total} 個行為。")
        print(f"💾 結果已儲存至: {OUT_PATH}")

if __name__ == "__main__":
    main()