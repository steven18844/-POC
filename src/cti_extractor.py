import json
import re
import time
from pathlib import Path
from typing import List

import httpx

# =========================
# Ollama 基本設定
# =========================
OLLAMA_URL = "http://localhost:11434/api/chat"
MODEL = "qwen2.5:3b-instruct"  # 你現在拉的模型

# =========================
# Prompt（注意 JSON 大括號要用 {{ }} 逃逸給 format）
# =========================
ATOMIC_PROMPT = """You are a helpful AI assistant specialized in cybersecurity.
Task: Extract sentences from the given text that are valuable for TTP extraction in relation to malware/adversary behavior.

Important rules:
- If a single sentence includes multiple techniques/behaviors, split them so each behavior is on its own line.
- Do not add explanations. Do not output MITRE IDs.
- Each action must be ONE concise sentence describing ONE behavior.
- Remove citations, URLs, and unrelated background.

Output format (MUST follow exactly):
- Output ONLY valid JSON in one object.
- Use this schema exactly: {{"actions": ["...", "..."]}}

Given text:
<<<{text}>>>
"""


# =========================
# Timeout 設定（CPU-only 需要很大的 read timeout）
# =========================
# connect：如果 Ollama 沒起來，5 秒內就要報錯（不要傻等）
# read：CPU 推理可能很久，給 15 分鐘（你可以再加）
# write/pool：一般就好
HTTP_TIMEOUT = httpx.Timeout(connect=5.0, read=900.0, write=30.0, pool=30.0)

# =========================
# 大段落切 chunk 的設定
# =========================
MAX_CHARS_PER_CHUNK = 1200
# 為什麼需要切 chunk？
# - LLM 推理時間跟輸入長度高度相關
# - 你是做「抽行為句」，不是做全文理解，切塊不會破壞太多
# - 切塊能讓你每次請求都更快回應，減少「看起來卡住」的感覺

# =========================
# 重試設定
# =========================
MAX_RETRIES = 2  # 同一個 chunk 最多重試幾次
RETRY_SLEEP_SEC = 2  # 重試前先睡一下


def _extract_json_obj(text: str) -> dict:
    """
    從模型輸出中抓 JSON 物件。

    為什麼要這樣做？
    - LLM 偶爾會在 JSON 前後多講一句話
    - 我們用正則抓出第一個 {...} 再 json.loads，讓 parser 更穩
    """
    m = re.search(r"\{.*\}", text, flags=re.S)
    if not m:
        raise ValueError(f"Model did not return JSON:\n{text}")
    return json.loads(m.group(0))


def call_ollama_once(chunk: str) -> List[str]:
    """
    呼叫一次 Ollama，抽取 actions。
    """
    prompt = ATOMIC_PROMPT.format(text=chunk)

    payload = {
        "model": MODEL,
        "messages": [{"role": "user", "content": prompt}],
        "stream": False,  # 你要 streaming 也可以，但先用最簡單穩定版
        "options": {
            "temperature": 0.1,  # 低溫度：避免亂寫、格式更穩
        },
    }

    # 這裡會「等很久」是正常的：CPU-only 推理會慢
    r = httpx.post(OLLAMA_URL, json=payload, timeout=HTTP_TIMEOUT)
    r.raise_for_status()

    content = r.json()["message"]["content"]
    obj = _extract_json_obj(content)

    actions = obj.get("actions", [])
    if not isinstance(actions, list):
        raise ValueError(f'Invalid JSON schema, "actions" is not a list:\n{obj}')

    # 基本清洗：去空白、去重（保留順序）
    cleaned: List[str] = []
    seen = set()
    for a in actions:
        if not isinstance(a, str):
            continue
        a = a.strip()
        if not a or a in seen:
            continue
        seen.add(a)
        cleaned.append(a)
    return cleaned


def call_ollama_with_retry(chunk: str) -> List[str]:
    """
    同一 chunk 呼叫 Ollama，若 JSON parse 失敗或其他可恢復錯誤就重試。
    """
    last_err = None
    for attempt in range(1, MAX_RETRIES + 2):  # 例如 MAX_RETRIES=2 → 最多 3 次
        try:
            return call_ollama_once(chunk)
        except (json.JSONDecodeError, ValueError, httpx.ReadTimeout, httpx.HTTPError) as e:
            last_err = e
            if attempt <= MAX_RETRIES + 1:
                print(f"  [LLM] attempt {attempt} failed: {type(e).__name__}: {e}")
            if attempt <= MAX_RETRIES + 1 and attempt <= MAX_RETRIES + 1:
                time.sleep(RETRY_SLEEP_SEC)
    # 全部失敗才拋出
    raise RuntimeError(f"LLM failed after retries: {last_err}") from last_err


def chunk_text(text: str, max_chars: int = MAX_CHARS_PER_CHUNK) -> List[str]:
    """
    把大段落切成小塊。先用最保守的「字元長度切」。
    為什麼不用句子切？
    - 句子切需要額外 NLP / regex，容易切錯
    - 你現在重點是先跑通 pipeline
    """
    text = text.strip()
    if len(text) <= max_chars:
        return [text]
    return [text[i:i + max_chars] for i in range(0, len(text), max_chars)]


def main():
    in_path = Path("../data/cti_raw_samples.txt")
    out_path = Path("./cti_actions.jsonl")

    if not in_path.exists():
        raise FileNotFoundError(f"找不到輸入檔：{in_path}（請確認 ../data/cti_raw_samples.txt 存在）")

    out_path.parent.mkdir(parents=True, exist_ok=True)

    raw = in_path.read_text(encoding="utf-8")
    paragraphs = [p.strip() for p in raw.split("\n\n") if p.strip()]

    print(f"[Extractor] total paragraphs = {len(paragraphs)}")
    print(f"[Extractor] model={MODEL} url={OLLAMA_URL}")
    print(f"[Extractor] chunk_max_chars={MAX_CHARS_PER_CHUNK}, timeout(read)={HTTP_TIMEOUT.read}s\n")

    with out_path.open("w", encoding="utf-8") as w:
        for pi, para in enumerate(paragraphs, start=1):
            t0 = time.time()
            print(f"[Extractor] paragraph {pi}/{len(paragraphs)} chars={len(para)}")

            chunks = chunk_text(para, MAX_CHARS_PER_CHUNK)
            all_actions: List[str] = []
            for ci, chunk in enumerate(chunks, start=1):
                print(f"  [Chunk] {ci}/{len(chunks)} chars={len(chunk)} → calling LLM...")
                actions = call_ollama_with_retry(chunk)
                print(f"  [Chunk] {ci}/{len(chunks)} got actions={len(actions)}")
                all_actions.extend(actions)

            # 去重（保留順序）
            dedup_actions = list(dict.fromkeys(all_actions))

            rec = {
                "id": pi,
                "paragraph": para,
                "actions": dedup_actions,
                "stats": {
                    "para_chars": len(para),
                    "chunks": len(chunks),
                    "actions": len(dedup_actions),
                    "elapsed_sec": round(time.time() - t0, 2),
                },
            }
            w.write(json.dumps(rec, ensure_ascii=False) + "\n")

            print(f"[Extractor] paragraph {pi} done. actions={len(dedup_actions)} elapsed={rec['stats']['elapsed_sec']}s\n")

    print(f"[OK] wrote: {out_path}")


if __name__ == "__main__":
    main()
