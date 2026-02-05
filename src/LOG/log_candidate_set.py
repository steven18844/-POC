import json
import argparse
import sys
import os
from pathlib import Path
from collections import defaultdict, Counter

# ==========================================
# 路徑設定 (自動定位到 src/LOG)
# ==========================================
current_script_dir = Path(__file__).resolve().parent
project_root = current_script_dir.parent
sys.path.append(str(project_root))

# 輸入：含有 Top-K 與 Vote 的詳細候選檔
INPUT_PATH = current_script_dir / "log_action_candidates.jsonl"

# 輸出：聚合後的 TTP ID 清單 (給 Validator 用的精簡版)
OUT_PATH = current_script_dir / "log_candidates_set.jsonl"

TOP_N = 10  # 每個 Batch 取前 N 個最高分的 Technique

def main():
    # 1. 設定參數解析 (支援指定 Batch)
    parser = argparse.ArgumentParser(description="Aggregate Log Candidates by Batch")
    parser.add_argument("--batch", type=int, help="指定要處理的 Batch ID (若不指定則處理全部)")
    args = parser.parse_args()

    if not INPUT_PATH.exists():
        print(f"❌ 找不到輸入檔：{INPUT_PATH}")
        return

    # 資料結構: batch_id -> Counter({technique_id: score})
    batch_votes = defaultdict(Counter)

    print(f"📂 讀取檔案: {INPUT_PATH}")
    
    # =========================
    # 2) 讀取並累加 Vote
    # =========================
    processed_count = 0
    with INPUT_PATH.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line: continue
            
            try:
                obj = json.loads(line)
                bid = obj.get("batch_id")
                
                # 過濾邏輯：如果有指定 batch 且不符，就跳過
                if args.batch is not None and bid != args.batch:
                    continue
                
                # 累加分數 (Vote 機制)
                # obj["vote"] 是一個 dict: {"T1110": 4, "T1078": 1}
                vote = obj.get("vote", {})
                for tech_id, cnt in vote.items():
                    batch_votes[bid][tech_id] += cnt
                    
                processed_count += 1
                
            except json.JSONDecodeError:
                continue

    if processed_count == 0:
        if args.batch:
            print(f"⚠️ 找不到 Batch ID {args.batch} 的資料。")
        else:
            print("⚠️ 輸入檔中沒有任何有效資料。")
        return

    # =========================
    # 3) 輸出精簡版聚合結果
    # =========================
    # 確保輸出目錄存在
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)

    with OUT_PATH.open("w", encoding="utf-8") as w:
        # 依照 batch_id 排序輸出，保持整齊
        for bid in sorted(batch_votes.keys()):
            counter = batch_votes[bid]
            
            # 取出票數最高的前 N 名
            ranked = counter.most_common(TOP_N)

            # 組合輸出格式 (與 cti_candidates_set.jsonl 一致)
            rec = {
                "batch_id": bid,
                # 為了讓 LLM 知道分數差距，我們保留分數
                "technique_scores": {tech: score for tech, score in ranked},
                # 這是一個純 ID 的 List，方便 LLM 閱讀順序
                "ranked_techniques": [tech for tech, _ in ranked],
            }

            w.write(json.dumps(rec, ensure_ascii=False) + "\n")

    print(f"✅ 聚合完成！共處理 {len(batch_votes)} 個 Batch。")
    print(f"💾 精簡清單已儲存至: {OUT_PATH}")

if __name__ == "__main__":
    main()