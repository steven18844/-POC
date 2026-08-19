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
# 請確認這是你的 Ollama IP
OLLAMA_URL = os.getenv("OLLAMA_URL", "http://127.0.0.1:11434/api/chat")
MODEL = "llama3.1:8b" 

# 輸入檔案
CONTEXT_PATH = current_script_dir / "log_context_action.jsonl"
CANDIDATES_PATH = current_script_dir / "log_candidates_set.jsonl"
# 知識庫
ATTACK_STIX_PATH = project_root / "../data/cti/enterprise-attack/enterprise-attack.json"

# 輸出檔案
OUT_PATH = current_script_dir / "log_validate_rank.jsonl"

# 參數
TIMEOUT_READ = 120.0
RETRIES = 2

# ==========================================
# 2. Prompt 設計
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
The list should contain objects with "technique_id" and "reason", ordered from highest confidence to lowest.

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
    match = re.search(r"\{.*\}", text, flags=re.S)
    if match:
        try:
            return json.loads(match.group(0))
        except:
            pass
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
            "temperature": 0.0,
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
    
    # 讀取 Context
    batch_context_map = {}
    batch_meta_map = {}
    if CONTEXT_PATH.exists():
        with CONTEXT_PATH.open("r", encoding="utf-8") as f:
            for line in f:
                if not line.strip(): continue
                obj = json.loads(line)
                bid = obj.get("batch_id")
                batch_context_map[bid] = obj.get("llm_context", "")
                batch_meta_map[bid] = {
                    "start_line": obj.get("start_line"),
                    "end_line": obj.get("end_line"),
                    "window_group": obj.get("window_group"),
                }
    else:
        print(f"❌ Context file not found: {CONTEXT_PATH}")
        return

    # 讀取 Candidates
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

    # 決定 Batch
    if args.batch:
        target_batches = [args.batch]
    else:
        target_batches = sorted(batch_cand_map.keys())

    print(f"🎯 Validating {len(target_batches)} batches...")

    # B. 執行 Validator
    with OUT_PATH.open("a", encoding="utf-8") as w:
        for batch_id in tqdm(target_batches, desc="Validating", unit="batch"):
            
            narrative = batch_context_map.get(batch_id)
            candidates = batch_cand_map.get(batch_id)
            
            if not narrative or not candidates:
                continue
            
            # 建構 Prompt
            user_msg = build_user_message(narrative, candidates, id2name)
            full_prompt = VALIDATOR_PROMPT + "\n" + user_msg
            
            # 呼叫 LLM
            final_list = []
            for attempt in range(RETRIES):
                try:
                    resp = call_ollama(full_prompt)
                    json_out = extract_json(resp)
                    final_list = json_out.get("final_ttp_list", [])
                    if final_list:
                        break
                except Exception as e:
                    if attempt == RETRIES - 1:
                        tqdm.write(f"❌ Error batch {batch_id}: {e}")
                    time.sleep(1)
            
            # [修改點] 調整輸出順序：batch_id -> narrative_snippet -> candidates -> validated
            meta = batch_meta_map.get(batch_id, {})
            output_obj = {
                "batch_id": batch_id,
                "start_line": meta.get("start_line"),
                "end_line": meta.get("end_line"),
                "window_group": meta.get("window_group"),
                "narrative_snippet": narrative[:100] + "...", # 移到前面了
                "input_candidates": candidates,
                "validated_ttp_list": final_list
            }
            w.write(json.dumps(output_obj, ensure_ascii=False) + "\n")
            w.flush()

    print(f"\n✅ Validation complete! Results saved to: {OUT_PATH}")

if __name__ == "__main__":
    main()
