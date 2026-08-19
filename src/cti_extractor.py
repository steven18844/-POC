import json
import os
import re
import time
import argparse
from pathlib import Path
from typing import List, Set

import httpx
from tqdm import tqdm

# =========================
# 設定區
# =========================
OLLAMA_URL = os.getenv("OLLAMA_URL", "http://127.0.0.1:11434/api/chat")
MODEL = "llama3.1:8b"
MAX_CHARS_PER_CHUNK = 2000
HTTP_TIMEOUT = httpx.Timeout(connect=5.0, read=900.0, write=30.0, pool=30.0)
MAX_RETRIES = 2
RETRY_SLEEP_SEC = 2

ATOMIC_PROMPT = """You are a helpful AI assistant specialized in cybersecurity.
Task: Extract sentences from the given text that are valuable for TTP extraction in relation to malware/adversary behavior.

Important rules:
- If a single sentence includes multiple techniques/behaviors, split them so each behavior is on its own line.
- Do not merge multiple tools, malware components, protocols, commands, or actions into one action.
- If multiple tools, protocols, commands, malware families, or vulnerabilities are listed, create separate actions for each one.
- Split chained behavior into separate actions, such as download, execution, persistence, discovery, credential dumping, lateral movement, C2, exfiltration, and impact.
- Do not add explanations. Do not output MITRE IDs.
- Each action must be ONE short, procedure-like sentence describing ONE behavior.
- Each action should mention only ONE primary tool, technique, malware family, command, protocol, or vulnerability when possible.
- Remove citations, URLs, and unrelated background.
- Preserve security-relevant tool, protocol, script, command, and malware names in the action text.
- Prefer simple ATT&CK-procedure-like actions over long narrative summaries.
- Keep important keywords such as PowerShell, cmd, WMI, RDP, SMB, LSASS, Mimikatz, Cobalt Strike, AnyDesk, wget, curl, web shell, ransomware, C2, SFTP, FTP, HTTP, CVE IDs, and product names.
- Avoid vague wording like "performed malicious activity" when a concrete action can be stated.
- Do not combine cause, impact, and follow-on activity in the same action.

Good action examples:
- Used PowerShell to download a payload.
- Executed a Cobalt Strike beacon.
- Dumped credentials from LSASS.
- Used RDP for lateral movement.
- Exfiltrated data using SFTP.
- Deployed ransomware across the domain.
- Exploited CVE-2023-22527 on a Confluence server.
- Installed AnyDesk for remote access.

Output format (MUST follow exactly):
- Output ONLY valid JSON in one object.
- Use this schema exactly: {{"actions": ["...", "..."]}}

Given text:
<<<{text}>>>
"""
# """You are a helpful AI assistant specialized in cybersecurity.
# Task: Extract sentences from the given text that are valuable for TTP extraction in relation to malware/adversary behavior.

# Important rules:
# - If a single sentence includes multiple techniques/behaviors, split them so each behavior is on its own line.
# - Do not add explanations. Do not output MITRE IDs.
# - Each action must be ONE concise sentence describing ONE behavior.
# - Remove citations, URLs, and unrelated background.

# Output format (MUST follow exactly):
# - Output ONLY valid JSON in one object.
# - Use this schema exactly: {{"actions": ["...", "..."]}}

# Given text:
# <<<{text}>>>
# """
# 上述task可以改Extract concrete malware or adversary behaviors from the given text that provide evidence for MITRE ATT&CK technique mapping.
# =========================
# 工具函式
# =========================

def _extract_json_obj(text: str) -> dict:
    match = re.search(r"\{.*\}", text, flags=re.S)
    if not match:
        if "actions" in text and "[]" in text:
            return {"actions": []}
        fallback = []
        for line in str(text or "").splitlines():
            line = line.strip()
            line = re.sub(r"^[-*•\d\.\)\s]+", "", line).strip()
            line = line.strip('"').strip("'").strip()
            if not line or line.lower() in {"actions", "none", "[]"}:
                continue
            if len(line) < 12:
                continue
            fallback.append(line)
        if fallback:
            return {"actions": fallback}
        raise ValueError(f"Model did not return JSON:\n{text}")
    try:
        return json.loads(match.group(0))
    except json.JSONDecodeError:
        fallback = re.findall(r'"([^"]{12,})"', match.group(0))
        if fallback:
            return {"actions": fallback}
        raise

def call_ollama_once(chunk: str) -> List[str]:
    prompt = ATOMIC_PROMPT.replace("{text}", chunk)
    payload = {
        "model": MODEL,
        "messages": [{"role": "user", "content": prompt}],
        "stream": False,
        "options": {"temperature": 0.1},
    }
    
    r = httpx.post(OLLAMA_URL, json=payload, timeout=HTTP_TIMEOUT)
    r.raise_for_status()
    
    resp_json = r.json()
    content = resp_json.get("message", {}).get("content", "")
    
    obj = _extract_json_obj(content)
    actions = obj.get("actions", [])
    
    if not isinstance(actions, list):
        return []

    cleaned = []
    seen = set()
    for a in actions:
        if isinstance(a, str) and a.strip():
            a = a.strip()
            if a not in seen:
                seen.add(a)
                cleaned.append(a)
    return cleaned

def call_ollama_with_retry(chunk: str) -> List[str]:
    for attempt in range(1, MAX_RETRIES + 2):
        try:
            return call_ollama_once(chunk)
        except Exception as e:
            # 只在真的有問題時才寫 Log，不影響流程
            if attempt <= MAX_RETRIES:
                # 使用 tqdm.write 才不會打亂進度條
                # tqdm.write(f"  ⚠️ LLM Retry {attempt}/{MAX_RETRIES}: {e}")
                time.sleep(RETRY_SLEEP_SEC)
    # 如果重試多次還是失敗，回傳空陣列，不要讓程式崩潰
    # (這不是跳過，而是這一小段文字 LLM 真的看不懂)
    tqdm.write("  ❌ Chunk failed after retries.")
    return []

def chunk_text(text: str, max_chars: int = MAX_CHARS_PER_CHUNK) -> List[str]:
    # ==========================================
    # [核心修復] 這裡徹底排除了 AttributeError
    # ==========================================
    # 邏輯：不管 text 是 None 還是什麼怪東西，這裡強制轉成字串
    # 如果是 None，(text or "") 會變成 ""
    # 然後 str() 確保它是字串型別
    text = str(text or "")
    
    text = text.strip()
    if not text: return []
    if len(text) <= max_chars:
        return [text]
    return [text[i:i + max_chars] for i in range(0, len(text), max_chars)]

def get_processed_source_indices(output_path: Path) -> Set[int]:
    processed_indices = set()
    if output_path.exists():
        with output_path.open("r", encoding="utf-8") as f:
            for line in f:
                try:
                    rec = json.loads(line)
                    if "id" in rec:
                        processed_indices.add(rec["id"])
                except: pass
    return processed_indices

# =========================
# 主程式
# =========================
def main():
    parser = argparse.ArgumentParser(description="CTI Extractor Fixed")
    parser.add_argument("--batch", type=int, default=0, help="Number of articles to process in this run (0 = all)")
    args = parser.parse_args()

    base_dir = Path(__file__).resolve().parent.parent
    in_path = base_dir / "data/cti_article.jsonl" 
    out_path = base_dir / "src/cti_actions.jsonl"

    if not in_path.exists():
        print(f"❌ 找不到輸入檔: {in_path}")
        return

    # 1. 讀取資料
    print(f"📂 讀取來源: {in_path}")
    source_records = []
    with in_path.open("r", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                source_records.append(json.loads(line))
    
    total_records = len(source_records)
    print(f"📚 來源總篇數: {total_records}")

    # 2. 檢查進度 (Resume)
    processed_indices = get_processed_source_indices(out_path)
    print(f"⏭️  已完成篇數: {len(processed_indices)}")

    # 3. 找出待處理項目
    pending_items = []
    for idx, rec in enumerate(source_records, start=1):
        if idx not in processed_indices:
            pending_items.append((idx, rec))

    if not pending_items:
        print("🎉 所有資料已處理完畢！")
        return

    # 4. 應用 Batch 限制
    target_items = pending_items
    if args.batch > 0:
        target_items = pending_items[:args.batch]
        print(f"🚀 本次執行 Batch: {len(target_items)} 篇")
    else:
        print(f"🚀 本次執行: {len(target_items)} 篇 (全量)")

    # 5. 開始處理
    out_path.parent.mkdir(parents=True, exist_ok=True)
    
    with out_path.open("a", encoding="utf-8") as w:
        pbar = tqdm(target_items, desc="CTI Extraction", unit="doc")
        
        for original_idx, doc in pbar:
            pbar.set_description(f"Processing ID:{original_idx}")

            # ==========================================
            # [雙重保險] 讀取時就強制轉型
            # ==========================================
            # 這裡保證了 content 絕對是字串，絕無可能是 NoneType
            content = str(doc.get("content") or "")

            # 呼叫 chunk_text (裡面也有保險)
            chunks = chunk_text(content)
            all_actions = []
            
            for chunk in chunks:
                actions = call_ollama_with_retry(chunk)
                all_actions.extend(actions)

            # 去重
            dedup_actions = list(dict.fromkeys(all_actions))
            
            # 格式化輸出
            # 因為 content 已經確保是字串，這裡的切片也絕對安全
            truncated_paragraph = content[:200] + "..." if len(content) > 200 else content
            
            result = {
                "id": original_idx,
                "paragraph": truncated_paragraph,
                "actions": dedup_actions,
                "stats": {
                    "actions_count": len(dedup_actions)
                }
            }
            
            w.write(json.dumps(result, ensure_ascii=False) + "\n")
            w.flush()
            
            pbar.set_postfix(extracted=len(dedup_actions))

    print(f"\n🏁 任務完成。")

if __name__ == "__main__":
    main()
