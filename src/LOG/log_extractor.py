import json
import os
import re
import time
import argparse
import sys
import threading
import itertools
from pathlib import Path
from typing import List, Dict, Any
import httpx

# =========================
# 設定區
# =========================
# 請確認這是你顯卡機的 IP
OLLAMA_URL = os.getenv("OLLAMA_URL", "http://127.0.0.1:11434/api/chat")
MODEL = "llama3.1:8b" 

INPUT_FILE = "wazuh_analysis_result.json"  
OUTPUT_FILE = "log_context_action.jsonl" 

# Timeout 設定
HTTP_TIMEOUT = httpx.Timeout(connect=10.0, read=None, write=60.0, pool=60.0)

# =========================
# Prompt 設計 (已移除 New Findings 並中立化用語)
# =========================
EXTRACT_PROMPT = """You are a Log Data Specialist.
Your task is to analyze server logs and extract structured behavioral summaries objectively.

I will provide:
1. RAW LOGS: A batch of server logs.
2. DETECTION HINTS: Contextual alerts from SIEM (for reference only).

You must output a single JSON object with exactly two fields.
**CRITICAL INSTRUCTION**: Maintain strict neutrality. DO NOT use words like "Attacker", "Hacker", or "Intruder". Instead, use "Source IP", "Entity", or simply the IP address.

1. "context": 
   - Write a DETAILED CHRONOLOGICAL NARRATIVE of the observed events. 
   - Tell the full story objectively: "Source IP X attempted login as user Y at [Time], followed by IP Z initiating high-volume connection requests..."
   - Focus on technical facts: timestamps, IPs, users, and specific protocol responses (e.g., disconnects, failures).

2. "actions": 
   - A list of specific behavioral sentences. 
   - Format: "Source IP <IP> performed Action on Object".
   - Consolidate repeated events (e.g., "Source IP 1.2.3.4 performed high-volume authentication attempts").
   - Ensure ALL distinct source IPs found in the logs are included. Do not skip any events.

Input Data:
### DETECTION HINTS (Context):
{hints}

### RAW LOGS:
{logs}

Output JSON schema:
{{
  "context": "Detailed objective narrative...",
  "actions": [
    "Source IP 1.2.3.4 attempted SSH login with invalid user 'admin'.",
    "Source IP 5.6.7.8 performed high-volume brute force attempt on root user."
  ]
}}
"""

# =========================
# 輔助函式
# =========================
class Spinner:
    def __init__(self, message="LLM 思考中..."):
        self.spinner = itertools.cycle(['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'])
        self.message = message
        self.stop_running = False
        self.thread = None

    def start(self):
        self.stop_running = False
        self.thread = threading.Thread(target=self._animate)
        self.thread.start()

    def stop(self):
        self.stop_running = True
        if self.thread:
            self.thread.join()
        sys.stdout.write('\r' + ' ' * (len(self.message) + 10) + '\r')
        sys.stdout.flush()

    def _animate(self):
        while not self.stop_running:
            sys.stdout.write(f'\r{next(self.spinner)} {self.message}')
            sys.stdout.flush()
            time.sleep(0.1)

def _extract_json_obj(text: str) -> dict:
    """從 LLM 回應中提取 JSON"""
    m = re.search(r"\{.*\}", text, flags=re.S)
    if not m:
        raise ValueError(f"Model output not JSON:\n{text}")
    try:
        return json.loads(m.group(0))
    except json.JSONDecodeError:
        # 簡單的修復嘗試
        fixed_text = m.group(0).replace("'", '"')
        return json.loads(fixed_text)

def format_wazuh_hints(wazuh_analysis: List[Dict]) -> str:
    if not wazuh_analysis:
        return "None."
    
    hints = []
    for item in wazuh_analysis:
        desc = item.get("description", "N/A")
        hints.append(f"- {desc}")
    return "\n".join(hints)

def call_ollama(logs_str: str, hints_str: str) -> Dict[str, Any]:
    prompt = EXTRACT_PROMPT.format(logs=logs_str, hints=hints_str)

    payload = {
        "model": MODEL,
        "messages": [{"role": "user", "content": prompt}],
        "stream": False,
        "options": {"temperature": 0.0} 
    }

    spinner = Spinner(message=f"正在呼叫 {MODEL} 進行推理...")
    spinner.start()

    try:
        r = httpx.post(OLLAMA_URL, json=payload, timeout=HTTP_TIMEOUT)
        r.raise_for_status()
        content = r.json()["message"]["content"]
        spinner.stop()
        return _extract_json_obj(content)
    except Exception as e:
        spinner.stop()
        print(f"\n❌ LLM Error: {e}")
        return None

# =========================
# 主邏輯
# =========================
def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--batch", type=int, help="指定 Batch ID")
    args = parser.parse_args()

    in_path = Path(INPUT_FILE)
    out_path = Path(OUTPUT_FILE)

    if not in_path.exists():
        print("❌ 找不到 input 檔")
        return

    with open(in_path, "r", encoding="utf-8") as f:
        all_batches = json.load(f)

    # 選擇批次
    if args.batch:
        target_batch = next((b for b in all_batches if b["batch_id"] == args.batch), None)
    else:
        target_batch = all_batches[-1] # 預設抓最新的一筆

    if not target_batch:
        print("❌ 找不到資料")
        return

    batch_id = target_batch.get("batch_id")
    logs = target_batch.get("input_logs", [])
    wazuh_result = target_batch.get("wazuh_analysis", [])

    print(f"🎯 Processing Batch {batch_id} | Logs: {len(logs)} lines")
    
    # 執行推理
    llm_output = call_ollama("\n".join(logs), format_wazuh_hints(wazuh_result))

    if llm_output:
        # ==========================================
        # 修改：只保留 context 和 actions，移除 new_findings
        # ==========================================
        record = {
            "batch_id": batch_id,
            "start_line": target_batch.get("start_line"),
            "end_line": target_batch.get("end_line"),
            "window_group": target_batch.get("window_group"),
            "llm_context": llm_output.get("context", "N/A"),
            "llm_actions": llm_output.get("actions", [])
        }
        
        # 寫入檔案 (Append模式)
        with open(out_path, "a", encoding="utf-8") as w:
            w.write(json.dumps(record, ensure_ascii=False) + "\n")
        
        print("\n✅ 分析完成:")
        print(f"📖 Context: {record['llm_context'][:100]}...")
        print(f"🎬 Actions: {len(record['llm_actions'])} found.")
        print(f"💾 Saved to {out_path}")
    else:
        print("❌ 失敗")

if __name__ == "__main__":
    main()
