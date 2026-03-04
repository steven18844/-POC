import requests
import json
import uuid
import time
import re
from bs4 import BeautifulSoup
from pathlib import Path

# ==========================================
# 1. 設定
# ==========================================
current_script_dir = Path(__file__).resolve().parent
project_root = current_script_dir.parent.parent
DATA_DIR = project_root / "data"

# 為了區分，建議存成一個新檔案，保證裡面全是精華
OUTPUT_FILE = DATA_DIR / "cti_article.jsonl" 

HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
}

MAIN_SITEMAP_URL = "https://www.trendmicro.com/sitemap.xml"
TARGET_YEAR_SLUGS = ["/23/", "/24/", "/25/", "/26/"]

# [絕對標準] 只有包含這些標題的文章，才有資格被收錄
TARGET_HEADERS = [
    "key takeaways", 
    "infection chain", 
    "attack overview", 
    "campaign analysis", 
    "executive summary"
]

# ==========================================
# 2. Sitemap 邏輯 (排序優化)
# ==========================================
def get_research_links():
    print(f"📡 連接 Trend Micro Sitemap...")
    try:
        resp = requests.get(MAIN_SITEMAP_URL, headers=HEADERS, timeout=15)
        if resp.status_code != 200: return []
        
        sub_maps = re.findall(r'<loc>(https?://.*?en_us.*?)</loc>', resp.text)
        if not sub_maps: 
            sub_maps = re.findall(r'<loc>(https?://.*?research.*?)</loc>', resp.text)
            
        target_map = sub_maps[0] if sub_maps else None
        if not target_map: return []
            
        print(f"   🔍 讀取子 Sitemap: {target_map}")
        resp_sub = requests.get(target_map, headers=HEADERS, timeout=15)
        all_urls = re.findall(r'<loc>(https?://.*?)</loc>', resp_sub.text)
        
        filtered_links = []
        for url in all_urls:
            if "/research/" in url and ".html" in url:
                if any(y in url for y in TARGET_YEAR_SLUGS):
                    filtered_links.append(url)
        
        # [關鍵] 倒序排列：2026 -> 2025 -> ...
        sorted_links = sorted(list(set(filtered_links)), reverse=True)
        
        print(f"   ✅ 找到 {len(sorted_links)} 篇近年報告，準備進行嚴格篩選！")
        return sorted_links

    except Exception as e:
        print(f"   ❌ Sitemap 錯誤: {e}")
        return []

# ==========================================
# 3. 嚴格內容萃取 (Strict Only)
# ==========================================
def extract_strict_narrative(url):
    try:
        resp = requests.get(url, headers=HEADERS, timeout=15)
        if resp.status_code != 200: return None
        soup = BeautifulSoup(resp.content, "html.parser")
        
        article_body = soup.find("div", class_="blogContent")
        if not article_body: article_body = soup.find("main")
        if not article_body: article_body = soup

        target_header = None
        headers = article_body.find_all(['h2', 'h3', 'strong', 'b'])
        
        # 尋找目標標題
        for tag in headers:
            text = tag.get_text(strip=True).lower()
            if any(k in text for k in TARGET_HEADERS):
                target_header = tag
                break
        
        # [核心邏輯] 沒找到標題？直接回傳 None，絕不妥協！
        if not target_header:
            return None

        # 找到後，抓取內容
        content_parts = []
        curr = target_header.next_element
        while curr:
            if curr.name in ['h2', 'h3'] and curr != target_header and len(curr.get_text(strip=True)) > 5:
                break
            
            if curr.name in ['ul', 'ol']:
                for li in curr.find_all('li'):
                    content_parts.append(f"- {li.get_text(strip=True)}")
            elif curr.name == 'p':
                txt = curr.get_text(strip=True)
                if len(txt) > 20:
                    content_parts.append(txt)
            
            curr = curr.next_element
            if len("\n".join(content_parts)) > 2000: break

        if not content_parts:
            return None

        return "\n".join(content_parts)

    except Exception:
        return None

# ==========================================
# 4. 主程式
# ==========================================
def main():
    print(f"📂 目標存檔: {OUTPUT_FILE}")
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    
    links = get_research_links()
    
    processed_urls = set()
    if OUTPUT_FILE.exists():
        with open(OUTPUT_FILE, "r", encoding="utf-8") as f:
            for line in f:
                try: processed_urls.add(json.loads(line)['url'])
                except: pass

    print(f"🚀 開始全量掃描 (嚴格模式)...")
    
    new_count = 0
    with open(OUTPUT_FILE, "a", encoding="utf-8") as f:
        for i, url in enumerate(links):
            if url in processed_urls: continue
            
            # [已移除限制] 這次會跑完全部 1700+ 篇
            
            slug = url.split("/")[-1][:40]
            # print(f"[{i+1}/{len(links)}] 檢查: {slug}...", end=" ") 
            # 為了版面乾淨，只有抓到時才印出，或每 50 篇印一次進度
            if i % 50 == 0:
                print(f"   ...已檢查 {i} 篇 (目前命中 {new_count} 篇)")

            narrative = extract_strict_narrative(url)
            
            if narrative:
                print(f"[{i+1}] ✅ 捕獲黃金樣本: {slug}")
                record = {
                    "doc_id": str(uuid.uuid4()),
                    "source": "Trend Micro Research",
                    #"title": slug,
                    "url": url,
                    "content": narrative
                }
                f.write(json.dumps(record, ensure_ascii=False) + "\n")
                f.flush()
                processed_urls.add(url)
                new_count += 1
            else:
                # print(f"⚠️  無標題 (跳過)")
                pass
            
            time.sleep(0.2)

    print(f"\n🎉 掃描完成！")
    print(f"   共檢查: {len(links)} 篇")
    print(f"   成功捕獲: {new_count} 篇 (這些都是有 Key Takeaways 的精華)")
    print(f"💾 檔案位置: {OUTPUT_FILE}")

if __name__ == "__main__":
    main()