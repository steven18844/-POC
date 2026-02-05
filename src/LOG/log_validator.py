import json
import re
import time
import argparse
import sys
import os
from pathlib import Path
from typing import Dict, Any, List

import httpx
from tqdm import tqdm

# ==========================================
# 0. 路徑與環境設定
# ==========================================
current_script_dir = Path(__file__).resolve().parent
project_root = current_script_dir.parent
sys.path.append(str(project_root))
print(f"🔄 Switching working directory to: {project_root}")
os.chdir(project_root)

# ==========================================
# 1. 設定區 (Configuration)
# ==========================================
# 請確認這是你的 Ollama IP (若是本機則用 localhost)
OLLAMA_URL = "http://192.168.50.235:11434/api/chat"
MODEL = "llama3.1:8b" 

# 輸入檔案
# 1. 故事來源: log_context_action.jsonl (提供 llm_context)
CONTEXT_PATH = current_script_dir / "log_context_action.jsonl"
# 2. 選項來源: log_candidates_set.jsonl (提供 ranked_techniques)
CANDIDATES_PATH = current_script_dir / "log_candidates_set.jsonl"
# 3. 知識庫: MITRE STIX (用來查 ID 對應的名稱)
ATTACK_STIX_PATH = project_root / "../data/cti/enterprise-attack/enterprise-attack.json"

# 輸出檔案
OUT_PATH = current_script_dir / "log_validate_rank.jsonl"

# 參數
TIMEOUT_READ = 120.0  # 秒
RETRIES = 2

# ==========================================
# 2. Prompt 設計 (針對 Log 驗證特化)
# ==========================================
VALIDATOR_PROMPT = """You are a Cybersecurity Forensic Analyst.

Task:
Analyze the provided "Log Narrative" (derived from raw server logs) and the "Candidate List" of MITRE ATT&CK techniques.
Your goal is to VALIDATE which techniques actually occurred based on the log evidence.

Instructions:
1. Read the Log Narrative carefully. It describes factual events (IPs, timestamps, actions).
2. For each technique in the Candidate List, ask: "Does the log narrative explicitly support this?"
3. STRICTLY REMOVE hallucinations or irrelevant techniques.
   - Example: If logs show "login failed", T1110 (Brute Force) is VALID.
   - Example: If logs DO NOT show packet capture or interface promiscuous mode, T1040 (Network Sniffing) is INVALID.
4. Output the final validated list with a brief reason for each.

Input Format:
- Log Narrative: A chronological story of the attack.
- Candidate List: Potential TTPs found by vector search (may contain noise).

Output Format (Strict JSON):
Return a JSON object with a single key "final_ttp_list".
The list should contain objects with "technique_id" and "reason".

Example Output:
{
  "final_ttp_list": [
    {"technique_id": "T1110", "reason": "Logs show multiple failed login attempts from a single IP."},
    {"technique_id": "T1078", "reason": "Source IP attempted to login with valid usernames like 'root'."}
  ]
}

DO NOT output any text outside the JSON object.
"""

# ==========================================
# 3. 輔助函式
# ==========================================

def load_technique_meta(stix_path: Path) -> Dict[str, str]:
    """從 STIX 讀取 TTP ID -> Name"""
    if not stix_path.exists():
        print(f"⚠️ Warning: STIX file not found at {stix_path}. IDs will lack names.")
        return {}
        
    print(f"📂 Loading STIX data from: {stix_path}")
    with stix_path.open("r", encoding="utf-8") as f:
        data = json.load(f)

    id2name = {}
    for obj in data.get("objects", []):
        if obj.get("type") == "attack-pattern":
            tid = ""
            for ref in obj.get("external_references", []):
                if ref.get("source_name") == "mitre-attack":
                    tid = ref.get("external_id")
                    break
            if tid:
                id2name[tid] = obj.get("name", "Unknown")
    return id2name

def build_user_message(narrative: str, candidates: List[str], id2name: Dict[str, str]) -> str:
    cand_str = ""
    for tid in candidates:
        name = id2name.get(tid, "Unknown")
        cand_str += f"- {tid} ({name})\n"

    return (
        f"### Log Narrative ###\n{narrative}\n\n"
        f"### Candidate List ###\n{cand_str}\n"
    )

def extract_json(text: str) -> Dict:
    """從 LLM 回應提取 JSON"""
    match = re.search(r"\{.*\}", text, flags=re.S)
    if match:
        try:
            return json.loads(match.group(0))
        except:
            pass
    # 嘗試修復常見錯誤
    try:
        return json.loads(text)
    except:
        return {}

def call_ollama(prompt: str) -> str:
    payload = {
        "model": MODEL,
        "messages": [{"role": "user", "content": prompt}],
        "stream": False,
        "options": {
            "temperature": 0.0, # 驗證需要精準，溫度設 0
            "num_predict": 512
        },
    }
    r = httpx.post(OLLAMA_URL, json=payload, timeout=TIMEOUT_READ)
    r.raise_for_status()
    return r.json()["message"]["content"]

# ==========================================
# 4. 主程式
# ==========================================
def main():
    parser = argparse.ArgumentParser(description="Log TTP Validator")
    parser.add_argument("--batch", type=int, help="指定要處理的 Batch ID")
    args = parser.parse_args()

    # A. 載入資料
    id2name = load_technique_meta(ATTACK_STIX_PATH)
    
    # 讀取 Context (Narrative)
    # Map: batch_id -> context_text
    batch_context_map = {}
    if CONTEXT_PATH.exists():
        with CONTEXT_PATH.open("r", encoding="utf-8") as f:
            for line in f:
                if not line.strip(): continue
                obj = json.loads(line)
                bid = obj.get("batch_id")
                batch_context_map[bid] = obj.get("llm_context", "")
    else:
        print(f"❌ Context file not found: {CONTEXT_PATH}")
        return

    # 讀取 Candidates
    # Map: batch_id -> [TID1, TID2...]
    batch_cand_map = {}
    if CANDIDATES_PATH.exists():
        with CANDIDATES_PATH.open("r", encoding="utf-8") as f:
            for line in f:
                if not line.strip(): continue
                obj = json.loads(line)
                bid = obj.get("batch_id")
                batch_cand_map[bid] = obj.get("ranked_techniques", [])
    else:
        print(f"❌ Candidates file not found: {CANDIDATES_PATH}")
        return

    # 決定要處理哪些 Batch
    if args.batch:
        target_batches = [args.batch]
    else:
        target_batches = sorted(batch_cand_map.keys())

    print(f"🎯 Validating {len(target_batches)} batches...")

    # B. 執行 Validator 迴圈
    # 使用 append 模式，或者每次覆蓋 (這裡示範覆蓋，若要持續跑請改 'a')
    with OUT_PATH.open("w", encoding="utf-8") as w:
        for batch_id in tqdm(target_batches, desc="Validating", unit="batch"):
            
            narrative = batch_context_map.get(batch_id)
            candidates = batch_cand_map.get(batch_id)
            
            # 檢查資料完整性
            if not narrative:
                tqdm.write(f"⚠️ Batch {batch_id}: Missing context/narrative. Skipping.")
                continue
            if not candidates:
                tqdm.write(f"⚠️ Batch {batch_id}: Missing candidates. Skipping.")
                continue
            
            # 建構 Prompt
            user_msg = build_user_message(narrative, candidates, id2name)
            full_prompt = VALIDATOR_PROMPT + "\n" + user_msg
            
            # 呼叫 LLM (含重試機制)
            final_list = []
            for attempt in range(RETRIES):
                try:
                    resp = call_ollama(full_prompt)
                    json_out = extract_json(resp)
                    final_list = json_out.get("final_ttp_list", [])
                    if final_list: # 成功拿到資料就跳出
                        break
                except Exception as e:
                    if attempt == RETRIES - 1:
                        tqdm.write(f"❌ Error batch {batch_id}: {e}")
                    time.sleep(1)
            
            # 輸出結果
            output_obj = {
                "batch_id": batch_id,
                "input_candidates": candidates,
                "validated_ttp_list": final_list,
                # 把 context 前 50 字也存進去方便對照
                "narrative_snippet": narrative[:100] + "..." 
            }
            w.write(json.dumps(output_obj, ensure_ascii=False) + "\n")
            w.flush()

    print(f"\n✅ Validation complete! Results saved to: {OUT_PATH}")
    # 簡單預覽最後一筆結果
    if 'final_list' in locals() and final_list:
        print("-" * 40)
        print("🔍 Preview (Latest Batch):")
        for item in final_list:
            print(f"  • {item['technique_id']}: {item['reason']}")
        print("-" * 40)

if __name__ == "__main__":
    main()