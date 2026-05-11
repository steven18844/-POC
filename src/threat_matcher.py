import json
from pathlib import Path

# =========================
# 1. 設定區 (Configuration)
# =========================
src_dir = Path(__file__).resolve().parent

CTI_PATH = src_dir / "cti_validate_rank.jsonl"
LOG_PATH = src_dir / "LOG/log_validate_rank.jsonl"
OUT_PATH = src_dir / "basic_match_result.json"

MIN_OVERLAP = 1  # 最低命中門檻

# =========================
# 2. 輔助函式
# =========================
def extract_clean_ttps(validated_list: list) -> set:
    """
    將 LLM 輸出的 TTP 清單轉換為乾淨的 Set 集合。
    """
    ttps = set()
    for item in validated_list:
        if isinstance(item, dict):
            tid = item.get("technique_id", "")
            if tid:
                clean_tid = tid.split()[0].strip()
                ttps.add(clean_tid)
    return ttps

# =========================
# 3. 主程式
# =========================
def main():
    # A. 建立 CTI 知識庫字典
    cti_db = {}
    with CTI_PATH.open("r", encoding="utf-8") as f:
        for line in f:
            data = json.loads(line)
            doc_id = data.get("doc_id", "unknown")
            ttps = extract_clean_ttps(data.get("validated_ttp_list", []))
            if ttps:
                cti_db[doc_id] = ttps

    # B. 讀取日誌並進行匹配
    results = []
    with LOG_PATH.open("r", encoding="utf-8") as f:
        for i, line in enumerate(f, 1):
            log_entry = json.loads(line)
            
            batch_id = log_entry.get("log_batch_id")
            if not batch_id or batch_id == "unknown":
                batch_id = f"Log_#{i}"
            
            log_ttps = extract_clean_ttps(log_entry.get("validated_ttp_list", []))
            if not log_ttps:
                continue 

            # 暫存該筆日誌的所有匹配結果，以便後續排序
            current_batch_matches = []
            for cti_id, cti_ttps in cti_db.items():
                intersection = log_ttps.intersection(cti_ttps)
                
                if len(intersection) >= MIN_OVERLAP:
                    union = log_ttps.union(cti_ttps)
                    jaccard_score = len(intersection) / len(union) if len(union) > 0 else 0
                    
                    current_batch_matches.append({
                        "matched_cti_id": cti_id,
                        "overlap_count": len(intersection),
                        "jaccard_score": round(jaccard_score, 4),
                        "overlapping_ttps": list(intersection)
                    })

            # --- 關鍵修正：先排序，再印出 ---
            if current_batch_matches:
                # 依照 Jaccard Score 降冪排序
                current_batch_matches.sort(key=lambda x: x["jaccard_score"], reverse=True)
                
                # 排序後統一印到終端機
                for match in current_batch_matches:
                    print(f"[Match] Batch: {batch_id} | CTI: {match['matched_cti_id']} | Trust Score: {match['jaccard_score']:.3f}")

                results.append({
                    "log_batch_id": batch_id,
                    "extracted_log_ttps": list(log_ttps),
                    "total_cti_matches": len(current_batch_matches),
                    "match_details": current_batch_matches
                })

    # C. 輸出結果
    with OUT_PATH.open("w", encoding="utf-8") as w:
        json.dump(results, w, ensure_ascii=False, indent=4)
        
    print(f"\n處理完成。結果已儲存至 {OUT_PATH.name}")

if __name__ == "__main__":
    main()