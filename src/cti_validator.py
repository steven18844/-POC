import json
import os
import re
import time
from pathlib import Path
from typing import Dict, Any, List

import httpx
from tqdm import tqdm

# =========================
# 1. 設定區 (Configuration)
# =========================
OLLAMA_URL = os.getenv("OLLAMA_URL", "http://127.0.0.1:11434/api/chat")
MODEL = "llama3.1:8b"  # 確保你的 Ollama 有這個模型

# [最佳實踐] 自動定位專案根目錄，不管在哪執行都不會報錯路徑
base_dir = Path(__file__).resolve().parent.parent

# 輸入檔案
# 指向 data 資料夾內的原始文章
ACTIONS_PATH = base_dir / "data/cti_article.jsonl"
# 指向 src 資料夾內的候選名單
DOC_CAND_PATH = base_dir / "src/cti_candidates_set.jsonl"
# 指向 data 資料夾內的 STIX 檔
ATTACK_STIX_PATH = base_dir / "data/cti/enterprise-attack/enterprise-attack.json"

# 輸出檔案
# 輸出到 src 資料夾
OUT_PATH = base_dir / "src/cti_validate_rank.jsonl"

# 參數
TIMEOUT_READ = 1500.0  # 秒
RETRIES = 2

# =========================
# 2. Prompt 設計 (論文復現)
# =========================
# 依據論文 Figure 6 與 Section IV.C [cite: 317, 318]
# 指示 LLM 扮演專家，根據 Paragraph 驗證 Candidates
VALIDATOR_PROMPT = """You are a cybersecurity expert.

Task:
Analyze the provided "CTI Paragraph" and the "Candidate List" of MITRE ATT&CK techniques.
Select candidates that are supported by the paragraph, including actions that are clearly implied or necessary consequences of the described behavior

Instructions:
1. Read the paragraph carefully.
2. For each candidate technique, determine if the extracted behavior actually appears in the text.
3. Remove hallucinations or irrelevant techniques.
4. Rank the remaining techniques by likelihood (highest confidence first).
5. Keep a technique only when the paragraph contains concrete behavior evidence for that technique.
6. Prefer the most specific supported technique in the candidate list, but keep the parent if the text supports only the broader behavior.

Input Format:
- CTI Paragraph: A text describing cyber threats.
- Candidate List: Potential technique IDs found by vector search.

Output Format (Strict JSON):
Return a JSON object with a single key "final_ttp_list".
The list should contain objects with "technique_id" and "reason", ordered from highest confidence to lowest.

Example Output:
{
  "final_ttp_list": [
    {"technique_id": "T1071.001", "reason": "Text explicitly mentions HTTP traffic."},
    {"technique_id": "T1059.003", "reason": "Text mentions command execution."}
  ]
}

DO NOT output any text outside the JSON object.
"""
# """You are a cybersecurity expert.

# Task:
# Analyze the provided "CTI Paragraph" and the "Candidate List" of MITRE ATT&CK techniques.
# Select candidates that are supported by the paragraph, including actions that are clearly implied or necessary consequences of the described behavior

# Instructions:
# 1. Read the paragraph carefully.
# 2. For each candidate technique, determine if the extracted behavior actually appears in the text.
# 3. Remove hallucinations or irrelevant techniques.
# 4. Rank the remaining techniques by likelihood (highest confidence first).

# Input Format:
# - CTI Paragraph: A text describing cyber threats.
# - Candidate List: Potential technique IDs found by vector search.

# Output Format (Strict JSON):
# Return a JSON object with a single key "final_ttp_list".
# The list should contain objects with "technique_id" and "reason", ordered from highest confidence to lowest.

# Example Output:
# {
#   "final_ttp_list": [
#     {"technique_id": "T1071.001", "reason": "Text explicitly mentions HTTP traffic."},
#     {"technique_id": "T1059.003", "reason": "Text mentions command execution."}
#   ]
# }

# DO NOT output any text outside the JSON object.
# """

# =========================
# 3. 輔助函式
# =========================

def load_technique_meta(stix_path: Path) -> Dict[str, str]:
    """
    從 STIX 檔讀取 TTP ID 對應的名稱，幫助 LLM 理解 ID 的意義。
    回傳: {"T1059": "Command and Scripting Interpreter", ...}
    """
    if not stix_path.exists():
        print(f"Warning: STIX file not found at {stix_path}. IDs will lack names.")
        return {}
        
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
                name = obj.get("name", "Unknown")
                id2name[tid] = name
    return id2name

def build_user_message(paragraph: str, candidates: List[str], id2name: Dict[str, str]) -> str:
    # 格式化候選名單： T1059 (Command and Scripting Interpreter: short definition)
    cand_str = ""
    for tid in candidates:
        detail = id2name.get(tid, "Unknown")
        cand_str += f"- {tid} ({detail})\n"

    return (
        f"### CTI Paragraph ###\n{paragraph}\n\n"
        f"### Candidate List ###\n{cand_str}\n"
    )

def extract_json(text: str) -> Dict:
    """從 LLM 的廢話中提取 JSON"""
    match = re.search(r"\{.*\}", text, flags=re.S)
    if match:
        try:
            return json.loads(match.group(0))
        except:
            pass
    return json.loads(text)

def call_ollama(prompt: str) -> str:
    payload = {
        "model": MODEL,
        "messages": [{"role": "user", "content": prompt}],
        "stream": False,
        "options": {
            "temperature": 0.0, # 論文設定溫度為 0 
            "num_predict": 2048
        },
    }
    r = httpx.post(OLLAMA_URL, json=payload, timeout=TIMEOUT_READ)
    r.raise_for_status()
    return r.json()["message"]["content"]


def load_validated_docs(out_path: Path) -> set:
    """
    讀取既有 cti_validate_rank.jsonl，回傳已驗證過的 doc_id。
    讓 validator 重跑時只處理新增文件，不覆蓋舊結果。
    """
    validated = set()
    if not out_path.exists():
        return validated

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
                validated.add(doc_id)

    return validated


# =========================
# 4. 主程式
# =========================
def main():
    # A. 載入資料
    print("Loading data...")
    id2name = load_technique_meta(ATTACK_STIX_PATH)
    
    # 讀取 Paragraph (來源: cti_actions.jsonl)
    doc_para_map = {}
    with ACTIONS_PATH.open("r", encoding="utf-8") as f:
        for idx, line in enumerate(f, start=1):
            if line.strip():
                obj = json.loads(line)
                doc_para_map[idx] = obj.get("content", "")

    # 讀取 Candidates (來源: cti_candidates_set.jsonl)
    doc_cand_map = {}
    with DOC_CAND_PATH.open("r", encoding="utf-8") as f:
        for line in f:
            obj = json.loads(line)
            doc_id = obj.get("doc_id") or obj.get("id")
            # 確保這是 list
            doc_cand_map[doc_id] = obj.get("ranked_techniques", [])

    print(f"Found {len(doc_cand_map)} documents to validate.")
    validated_docs = load_validated_docs(OUT_PATH)
    print(f"Already validated documents: {len(validated_docs)}")

    # B. 執行 Validator 迴圈
    new_count = 0
    skipped_count = 0
    with OUT_PATH.open("a", encoding="utf-8") as w:
        # tqdm 進度條
        for doc_id, candidates in tqdm(doc_cand_map.items(), desc="Validating", unit="doc"):
            if doc_id in validated_docs:
                skipped_count += 1
                continue

            paragraph = doc_para_map.get(doc_id)
            
            # 檢查資料完整性
            if not paragraph or not candidates:
                continue
            
            # 建構 Prompt
            user_msg = build_user_message(paragraph, candidates, id2name)
            full_prompt = VALIDATOR_PROMPT + "\n" + user_msg
            
            # 呼叫 LLM
            final_list = []
            for attempt in range(RETRIES):
                try:
                    resp = call_ollama(full_prompt)
                    json_out = extract_json(resp)
                    final_list = json_out.get("final_ttp_list", [])
                    break
                except Exception as e:
                    if attempt == RETRIES - 1:
                        tqdm.write(f"Error doc {doc_id}: {e}")
                    time.sleep(1)
            
            # 輸出結果 (JSONL 格式)
            output_obj = {
                "doc_id": doc_id,
                "paragraph_snippet": paragraph[:50] + "...", # 方便人眼辨識
                "input_candidates": candidates,
                "validated_ttp_list": final_list # 這是最終結果
            }
            w.write(json.dumps(output_obj, ensure_ascii=False) + "\n")
            w.flush()
            new_count += 1

    print(f"Done! Validated list saved to {OUT_PATH}")
    print(f"New documents validated: {new_count}")
    print(f"Skipped existing documents: {skipped_count}")

if __name__ == "__main__":
    main()
