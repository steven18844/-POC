import json
import os
import re
import time
import uuid
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Set, Optional, Tuple
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup


# =========================
# 使用者設定區
# =========================

SOURCE_NAME = "Kaspersky Securelist"

THREAT_CATEGORIES_URL = "https://securelist.com/threat-categories/"

# 若只想抓指定分類，填分類名稱關鍵字；不分大小寫，部分符合即可。
# 例如：
# TARGET_CATEGORY_KEYWORDS = ["APT", "Spam and Phishing", "Vulnerabilities"]
#
# 若要抓全部 Threat Categories，設為空 list。
TARGET_CATEGORY_KEYWORDS = []

# 是否限制最大文章數。
# None = 不限制，會抓完所有分類頁發現的文章。
# 測試時可設 10 或 30。
MAX_ARTICLES = None

# 輸出檔案位置
current_script_dir = Path(__file__).resolve().parent
project_root = current_script_dir.parent.parent
DATA_DIR = project_root / "data"
DATA_DIR.mkdir(parents=True, exist_ok=True)

OUTPUT_FILE = DATA_DIR / "cti_article_securelist_threat_categories.jsonl"

# Ollama 設定
OLLAMA_HOST = os.getenv("OLLAMA_HOST", "http://127.0.0.1:11434")
OLLAMA_URL = f"{OLLAMA_HOST}/api/chat"
OLLAMA_TAGS_URL = f"{OLLAMA_HOST}/api/tags"
OLLAMA_MODEL = "llama3.1:8b"

# 抓網頁間隔，避免太密集請求
REQUEST_DELAY_SECONDS = 1.0

# 分類分頁最大防呆值，避免網站異常造成無限迴圈
MAX_PAGES_PER_CATEGORY = 200

# 每個 chunk 送給 LLM 的字元數
CHUNK_SIZE = 3500

# 每篇文章最多處理幾個 chunk
MAX_CHUNKS_PER_ARTICLE = 6

# 若文章太短，通常不是有效情資文章
MIN_ARTICLE_CHARS = 1200

# 每個 chunk 最多抽幾條候選攻擊行為
MAX_BULLETS_PER_CHUNK = 5

# 最後懶人包的條數範圍
FINAL_MIN_BULLETS = 6
FINAL_MAX_BULLETS = 10

# chunk 階段 LLM 最多輸出 token 數
LLM_NUM_PREDICT_CHUNK = 384

# final compression 階段 LLM 最多輸出 token 數
LLM_NUM_PREDICT_FINAL = 512

# Ollama timeout 秒數
OLLAMA_TIMEOUT_SECONDS = 600


# =========================
# HTTP 基本設定
# =========================

HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/120.0 Safari/537.36"
    )
}


# =========================
# 工具函式
# =========================

def now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def fetch_html(url: str) -> str:
    response = requests.get(url, headers=HEADERS, timeout=30)
    response.raise_for_status()
    return response.text


def fetch_html_no_raise(url: str) -> Tuple[int, str]:
    response = requests.get(url, headers=HEADERS, timeout=30)
    return response.status_code, response.text


def normalize_url(url: str) -> str:
    parsed = urlparse(url)
    cleaned = parsed._replace(fragment="", query="").geturl()
    return cleaned.rstrip("/") + "/"


def clean_text(text: str) -> str:
    text = re.sub(r"\s+", " ", text)
    return text.strip()


def category_matches_target(name: str, url: str) -> bool:
    if not TARGET_CATEGORY_KEYWORDS:
        return True

    haystack = f"{name} {url}".lower()

    return any(keyword.lower() in haystack for keyword in TARGET_CATEGORY_KEYWORDS)


def is_securelist_article_url(url: str) -> bool:
    parsed = urlparse(url)

    if parsed.netloc not in {"securelist.com", "www.securelist.com"}:
        return False

    path = parsed.path.strip("/")
    if not path:
        return False

    parts = path.split("/")

    blocked_prefixes = {
        "category",
        "tag",
        "author",
        "page",
        "about",
        "contacts",
        "privacy",
        "terms",
        "threat-category",
        "threat-categories",
        "wp-content",
    }

    if parts[0] in blocked_prefixes:
        return False

    # Securelist 文章 URL 常見格式：
    # https://securelist.com/article-slug/117842/
    return parts[-1].isdigit()


def extract_title(soup: BeautifulSoup) -> str:
    h1 = soup.find("h1")
    if h1:
        return h1.get_text(" ", strip=True)

    if soup.title:
        return soup.title.get_text(" ", strip=True)

    return ""


# =========================
# 分類與分頁爬取
# =========================

def discover_threat_categories() -> Dict[str, str]:
    """
    從 https://securelist.com/threat-categories/ 自動解析所有 threat-category 連結。
    """
    print(f"[{now()}] [INFO] Discovering threat categories from: {THREAT_CATEGORIES_URL}")

    html = fetch_html(THREAT_CATEGORIES_URL)
    soup = BeautifulSoup(html, "html.parser")

    categories: Dict[str, str] = {}

    for a in soup.find_all("a", href=True):
        name = clean_text(a.get_text(" ", strip=True))
        href = a["href"]

        if not name:
            continue

        full_url = normalize_url(urljoin(THREAT_CATEGORIES_URL, href))
        parsed = urlparse(full_url)

        if parsed.netloc not in {"securelist.com", "www.securelist.com"}:
            continue

        if not parsed.path.startswith("/threat-category/"):
            continue

        if category_matches_target(name, full_url):
            categories[name] = full_url

    print(f"[{now()}] [INFO] Threat categories discovered: {len(categories)}")

    for name, url in categories.items():
        print(f"  - {name}: {url}")

    return categories


def build_category_page_url(category_url: str, page: int) -> str:
    category_url = category_url.rstrip("/") + "/"

    if page == 1:
        return category_url

    return urljoin(category_url, f"page/{page}/")


def extract_article_urls_from_listing(html: str, page_url: str) -> List[str]:
    """
    從分類列表頁中抓文章 URL。
    """
    soup = BeautifulSoup(html, "html.parser")
    urls: Set[str] = set()

    for a in soup.find_all("a", href=True):
        href = a["href"]
        full_url = normalize_url(urljoin(page_url, href))

        if is_securelist_article_url(full_url):
            urls.add(full_url)

    return sorted(urls)


def crawl_category_article_urls(category_name: str, category_url: str) -> List[str]:
    """
    針對單一分類，從 page 1 一直抓到沒有新文章為止。
    """
    print("=" * 80)
    print(f"[{now()}] [CATEGORY] Start crawling category: {category_name}")
    print(f"[{now()}] [CATEGORY] URL: {category_url}")

    seen_urls: Set[str] = set()
    all_urls: List[str] = []

    for page in range(1, MAX_PAGES_PER_CATEGORY + 1):
        page_url = build_category_page_url(category_url, page)

        print(f"[{now()}] [CATEGORY] Fetching page {page}: {page_url}")

        try:
            status_code, html = fetch_html_no_raise(page_url)
        except Exception as exc:
            print(f"[{now()}] [CATEGORY] Stop: request failed on page {page}: {exc}")
            break

        if status_code != 200:
            print(f"[{now()}] [CATEGORY] Stop: HTTP {status_code} on page {page}")
            break

        page_urls = extract_article_urls_from_listing(html, page_url)

        new_urls = []
        for url in page_urls:
            if url not in seen_urls:
                seen_urls.add(url)
                new_urls.append(url)

        if not new_urls:
            print(f"[{now()}] [CATEGORY] Stop: no new article URLs on page {page}")
            break

        all_urls.extend(new_urls)

        print(f"[{now()}] [CATEGORY] Page {page}: {len(new_urls)} new article URLs")

        time.sleep(REQUEST_DELAY_SECONDS)

    print(f"[{now()}] [CATEGORY] Done: {category_name}, total URLs: {len(all_urls)}")

    return all_urls


def discover_all_article_urls() -> List[str]:
    """
    先抓分類，再逐分類抓所有分頁文章 URL。
    """
    categories = discover_threat_categories()

    global_seen: Set[str] = set()
    all_article_urls: List[str] = []

    for category_name, category_url in categories.items():
        category_urls = crawl_category_article_urls(category_name, category_url)

        for url in category_urls:
            if url not in global_seen:
                global_seen.add(url)
                all_article_urls.append(url)

        time.sleep(REQUEST_DELAY_SECONDS)

    if MAX_ARTICLES is not None:
        all_article_urls = all_article_urls[:MAX_ARTICLES]

    print("=" * 80)
    print(f"[{now()}] [INFO] Total unique article URLs discovered: {len(all_article_urls)}")

    return all_article_urls


# =========================
# 文章正文抽取
# =========================

def extract_article_text(html: str) -> Dict[str, str]:
    soup = BeautifulSoup(html, "html.parser")
    title = extract_title(soup)

    for tag in soup(["script", "style", "noscript", "nav", "footer", "header", "form"]):
        tag.decompose()

    article = soup.find("article")

    if article is None:
        article = soup.find("main")

    if article is None:
        article = soup.body

    paragraphs = []

    if article:
        for element in article.find_all(["p", "li", "h2", "h3", "h4", "td"], recursive=True):
            text = element.get_text(" ", strip=True)
            text = clean_text(text)

            if not text:
                continue

            lowered = text.lower()

            skip_phrases = [
                "subscribe",
                "share this",
                "related posts",
                "read more",
                "privacy policy",
                "cookie",
                "newsletter",
                "kaspersky daily",
                "leave a comment",
            ]

            if any(skip in lowered for skip in skip_phrases):
                continue

            paragraphs.append(text)

    content = "\n".join(paragraphs)
    content = clean_text(content)

    return {
        "title": title,
        "text": content,
    }


def split_text_into_chunks(text: str, chunk_size: int) -> List[str]:
    """
    依句子切 chunk，避免只截取文章前半段。
    """
    sentences = re.split(r"(?<=[.!?。！？])\s+", text)
    chunks = []
    current = ""

    for sentence in sentences:
        sentence = sentence.strip()
        if not sentence:
            continue

        if len(current) + len(sentence) + 1 <= chunk_size:
            current += " " + sentence
        else:
            if current.strip():
                chunks.append(current.strip())
            current = sentence

    if current.strip():
        chunks.append(current.strip())

    return chunks


# =========================
# Prompt
# =========================

def build_chunk_prompt(title: str, url: str, chunk_text: str, chunk_index: int, total_chunks: int) -> str:
    return f"""
You are a cybersecurity threat intelligence analyst.

Task:
Read this chunk of a cyber threat intelligence article and extract behavior-oriented key takeaways.

This is chunk {chunk_index} of {total_chunks}.

Important:
The output will be used later for MITRE ATT&CK TTP extraction.
Focus only on concrete attacker behaviors.

Rules:
1. Output bullet points only.
2. Output at most {MAX_BULLETS_PER_CHUNK} bullet points for this chunk.
3. Each bullet point must describe one concrete attacker behavior.
4. Include attacker actions such as phishing, exploitation, execution, malware loading, persistence, privilege escalation, defense evasion, credential access, discovery, lateral movement, command and control, exfiltration, or impact.
5. Include tools, malware, scripts, commands, payloads, or protocols only when tied to attacker behavior.
6. Do not include general background, vendor promotion, defensive recommendations, statistics, or unrelated news context.
7. Do not include pure IOC lists unless the IOC is tied to a concrete attacker behavior.
8. Do not invent information not supported by the text.
9. If no concrete attacker behavior is present in this chunk, output exactly:
- No concrete attacker behavior found.

Article title:
{title}

Article URL:
{url}

Article chunk:
{chunk_text}
""".strip()


def build_final_summary_prompt(title: str, url: str, bullets: List[str]) -> str:
    bullet_text = "\n".join(bullets)

    return f"""
You are a cybersecurity threat intelligence analyst.

Task:
Condense the following candidate attacker-behavior bullet points into a concise behavior-oriented summary of the entire CTI article.

Goal:
Produce a compact key takeaways summary that preserves the main attack behaviors while removing repetition and minor details.

Rules:
1. Output bullet points only.
2. Output {FINAL_MIN_BULLETS} to {FINAL_MAX_BULLETS} bullet points.
3. Each bullet must describe one important attacker behavior.
4. Merge duplicate or similar behaviors.
5. Prefer behaviors that represent major attack stages, such as initial access, execution, malware loading, persistence, defense evasion, discovery, lateral movement, command and control, exfiltration, or impact.
6. Keep important tools, malware names, payload names, attack methods, and infrastructure usage if they are central to the article.
7. Remove low-level implementation details unless they are essential to understanding the attack behavior.
8. Do not add information not present in the candidate bullets.
9. Do not include defensive recommendations, general background, statistics, or pure IOC lists.
10. If there are fewer than {FINAL_MIN_BULLETS} meaningful behaviors, output only the meaningful behaviors.
11. When possible, preserve one representative behavior from each major attack stage present in the article.

Article title:
{title}

Article URL:
{url}

Candidate attacker-behavior bullets:
{bullet_text}
""".strip()


# =========================
# Ollama
# =========================

def check_ollama_available() -> None:
    try:
        response = requests.get(OLLAMA_TAGS_URL, timeout=10)
        response.raise_for_status()
        print(f"[{now()}] [INFO] Ollama service is reachable: {OLLAMA_HOST}")
    except Exception as exc:
        print(f"[{now()}] [WARN] Cannot reach Ollama at {OLLAMA_HOST}")
        print(f"[{now()}] [WARN] Original error: {exc}")


def call_ollama_chat(prompt: str, num_predict: int) -> str:
    print(f"[{now()}] [LLM] Sending request to Ollama chat API...")
    print(f"[{now()}] [LLM] Prompt length: {len(prompt)} characters")

    payload = {
        "model": OLLAMA_MODEL,
        "messages": [
            {
                "role": "system",
                "content": (
                    "You are a cybersecurity threat intelligence analyst. "
                    "You extract and summarize only concrete attacker behaviors from CTI reports. "
                    "You must output bullet points only. "
                    "Do not invent information not present in the provided text."
                )
            },
            {
                "role": "user",
                "content": prompt
            }
        ],
        "stream": False,
        "options": {
            "temperature": 0.1,
            "top_p": 0.9,
            "num_predict": num_predict,
        }
    }

    start_time = time.time()

    response = requests.post(OLLAMA_URL, json=payload, timeout=OLLAMA_TIMEOUT_SECONDS)
    response.raise_for_status()

    elapsed = time.time() - start_time

    data = response.json()
    result = (
        data.get("message", {})
        .get("content", "")
        .strip()
    )

    print(f"[{now()}] [LLM] Ollama chat response received.")
    print(f"[{now()}] [LLM] Elapsed time: {elapsed:.2f} seconds")
    print(f"[{now()}] [LLM] Output length: {len(result)} characters")

    return result


# =========================
# Bullet 清理與壓縮
# =========================

def normalize_bullets(text: str) -> List[str]:
    lines = text.splitlines()
    bullets = []

    for line in lines:
        line = line.strip()

        if not line:
            continue

        if line.startswith("```"):
            continue

        line = re.sub(r"^\d+[\.\)]\s*", "- ", line)
        line = re.sub(r"^[•*]\s*", "- ", line)

        if not line.startswith("- "):
            line = "- " + line

        if "no concrete attacker behavior found" in line.lower():
            continue

        bullets.append(line)

    return bullets


def deduplicate_bullets(bullets: List[str]) -> List[str]:
    seen = set()
    unique = []

    for bullet in bullets:
        key = bullet.lower().strip()
        key = re.sub(r"\s+", " ", key)

        if len(key) < 25:
            continue

        if key not in seen:
            seen.add(key)
            unique.append(bullet)

    return unique


def compress_bullets_with_llm(title: str, url: str, bullets: List[str]) -> List[str]:
    if not bullets:
        return []

    print(f"[{now()}] [FINAL] Compressing candidate bullets into final summary...")
    print(f"[{now()}] [FINAL] Candidate bullets: {len(bullets)}")

    prompt = build_final_summary_prompt(title, url, bullets)
    output = call_ollama_chat(prompt, num_predict=LLM_NUM_PREDICT_FINAL)

    compressed = normalize_bullets(output)
    compressed = deduplicate_bullets(compressed)

    if len(compressed) > FINAL_MAX_BULLETS:
        compressed = compressed[:FINAL_MAX_BULLETS]

    print(f"[{now()}] [FINAL] Final compressed bullets: {len(compressed)}")

    return compressed


# =========================
# 單篇文章處理
# =========================

def process_article(url: str, index: int, total: int) -> Optional[Dict[str, str]]:
    print(f"[{now()}] [PROGRESS] Article {index}/{total}")
    print(f"[{now()}] [INFO] Fetching article: {url}")

    html = fetch_html(url)
    extracted = extract_article_text(html)

    title = extracted["title"]
    article_text = extracted["text"]

    print(f"[{now()}] [INFO] Article title: {title}")
    print(f"[{now()}] [INFO] Extracted article length: {len(article_text)} characters")

    if len(article_text) < MIN_ARTICLE_CHARS:
        print(f"[{now()}] [SKIP] Article too short or content extraction failed: {url}")
        return None

    chunks = split_text_into_chunks(article_text, CHUNK_SIZE)

    if not chunks:
        print(f"[{now()}] [SKIP] No valid chunks generated: {url}")
        return None

    chunks = chunks[:MAX_CHUNKS_PER_ARTICLE]

    print(f"[{now()}] [INFO] Total chunks to analyze: {len(chunks)}")

    all_bullets = []

    for chunk_index, chunk_text in enumerate(chunks, start=1):
        print(f"[{now()}] [CHUNK] Processing chunk {chunk_index}/{len(chunks)}")
        print(f"[{now()}] [CHUNK] Chunk length: {len(chunk_text)} characters")

        prompt = build_chunk_prompt(
            title=title,
            url=url,
            chunk_text=chunk_text,
            chunk_index=chunk_index,
            total_chunks=len(chunks)
        )

        try:
            llm_output = call_ollama_chat(prompt, num_predict=LLM_NUM_PREDICT_CHUNK)
            bullets = normalize_bullets(llm_output)
            print(f"[{now()}] [CHUNK] Extracted bullets from chunk: {len(bullets)}")
            all_bullets.extend(bullets)
        except Exception as exc:
            print(f"[{now()}] [ERROR] Failed to process chunk {chunk_index}: {exc}")

        time.sleep(0.5)

    unique_bullets = deduplicate_bullets(all_bullets)

    print(f"[{now()}] [INFO] Candidate bullets before final compression: {len(unique_bullets)}")

    compressed_bullets = compress_bullets_with_llm(title, url, unique_bullets)

    if not compressed_bullets:
        content = "- No concrete attacker behavior found."
    else:
        content = "\n".join(compressed_bullets)

    return {
        "doc_id": str(uuid.uuid4()),
        "source": SOURCE_NAME,
        "url": url,
        "title": title,
        "content": content,
        "created_at": now(),
    }


# =========================
# 主程式
# =========================

def main():
    print(f"[{now()}] [INFO] Starting Securelist CTI collection")
    print(f"[{now()}] [INFO] Model: {OLLAMA_MODEL}")
    print(f"[{now()}] [INFO] Ollama URL: {OLLAMA_URL}")
    print(f"[{now()}] [INFO] Output file: {OUTPUT_FILE}")
    print(f"[{now()}] [INFO] TARGET_CATEGORY_KEYWORDS: {TARGET_CATEGORY_KEYWORDS or 'ALL'}")
    print(f"[{now()}] [INFO] MAX_ARTICLES: {MAX_ARTICLES}")
    print(f"[{now()}] [INFO] CHUNK_SIZE: {CHUNK_SIZE}")
    print(f"[{now()}] [INFO] MAX_CHUNKS_PER_ARTICLE: {MAX_CHUNKS_PER_ARTICLE}")
    print(f"[{now()}] [INFO] MAX_BULLETS_PER_CHUNK: {MAX_BULLETS_PER_CHUNK}")
    print(f"[{now()}] [INFO] FINAL_BULLETS: {FINAL_MIN_BULLETS}-{FINAL_MAX_BULLETS}")

    check_ollama_available()

    try:
        all_article_urls = discover_all_article_urls()
    except Exception as exc:
        print(f"[{now()}] [ERROR] Failed during article discovery: {exc}")
        return

    if not all_article_urls:
        print(f"[{now()}] [DONE] No article URLs found.")
        return

    print(f"[{now()}] [INFO] Article list:")
    for idx, url in enumerate(all_article_urls, start=1):
        print(f"  {idx:04d}. {url}")

    processed_count = 0
    skipped_count = 0
    failed_count = 0

    with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
        total_articles = len(all_article_urls)

        for index, url in enumerate(all_article_urls, start=1):
            print("=" * 80)
            article_start_time = time.time()

            try:
                result = process_article(url, index, total_articles)

                if result is not None:
                    f.write(json.dumps(result, ensure_ascii=False) + "\n")
                    f.flush()

                    processed_count += 1
                    elapsed = time.time() - article_start_time

                    print(f"[{now()}] [OK] Saved article {processed_count}: {url}")
                    print(f"[{now()}] [OK] Article elapsed time: {elapsed:.2f} seconds")
                else:
                    skipped_count += 1

            except Exception as exc:
                failed_count += 1
                print(f"[{now()}] [ERROR] Failed to process {url}: {exc}")

            print(
                f"[{now()}] [SUMMARY] "
                f"Saved={processed_count}, Skipped={skipped_count}, Failed={failed_count}"
            )

            time.sleep(REQUEST_DELAY_SECONDS)

    print("=" * 80)
    print(f"[{now()}] [DONE] Saved {processed_count} articles to {OUTPUT_FILE}")
    print(f"[{now()}] [DONE] Skipped {skipped_count} articles.")
    print(f"[{now()}] [DONE] Failed {failed_count} articles.")


if __name__ == "__main__":
    main()
