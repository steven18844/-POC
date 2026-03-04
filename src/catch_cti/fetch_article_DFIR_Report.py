import requests
import json
import uuid
import time
import sys
from bs4 import BeautifulSoup
from pathlib import Path

# ==========================================
# 1. 自動定位存檔路徑
# ==========================================
current_script_dir = Path(__file__).resolve().parent
project_root = current_script_dir.parent.parent
DATA_DIR = project_root / "data"
OUTPUT_FILE = DATA_DIR / "cti_article.jsonl"

# ==========================================
# 2. 設定
# ==========================================
BASE_URL = "https://thedfirreport.com"
HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
}

# [修改點] 調大頁數上限，確保抓取所有歷史資料 (目前大約 50-60 頁)
MAX_PAGES = 60 

def get_article_links_from_page(page_num):
    """抓取第 N 頁的所有文章連結"""
    if page_num == 1:
        url = BASE_URL
    else:
        url = f"{BASE_URL}/page/{page_num}/"

    print(f"📄 正在讀取第 {page_num} 頁列表: {url}")
    try:
        resp = requests.get(url, headers=HEADERS, timeout=15)
        
        # 如果遇到 404，代表已經翻到最後一頁了，回傳 None 通知主程式停止
        if resp.status_code == 404: 
            print("   🏁 已到達最後一頁 (404 Not Found)。")
            return None
            
        if resp.status_code != 200: 
            return []

        soup = BeautifulSoup(resp.content, "html.parser")
        links = []
        articles = soup.find_all("article")
        for article in articles:
            link_tag = article.find("a", href=True)
            if link_tag:
                link = link_tag['href']
                if "/category/" not in link and "/tag/" not in link:
                    links.append(link)
        return list(set(links))
    except Exception:
        return []

def extract_case_summary(soup):
    """只抓取 Case Summary / Executive Summary / Key Takeaways"""
    content = ""
    target_headers = ["Case Summary", "Executive Summary", "Key Takeaways", "Summary"]
    
    entry_content = soup.find("div", class_="entry-content")
    if not entry_content:
        entry_content = soup.find("article")
    
    if not entry_content:
        return ""

    found_start = False
    extracted_elements = []
    
    for tag in entry_content.find_all(['h2', 'h3', 'h4', 'p', 'ul', 'ol']):
        text = tag.get_text(strip=True)
        
        if not found_start:
            if tag.name in ['h2', 'h3', 'h4'] and any(k in text for k in target_headers):
                found_start = True
                continue 
        
        if found_start:
            # 遇到下一個大標題就停止
            if tag.name in ['h2', 'h3'] and len(text) > 0:
                break
            extracted_elements.append(text)
    
    # 備案：找不到標題就抓前 5 段
    if not extracted_elements:
        paragraphs = entry_content.find_all('p', limit=5)
        extracted_elements = [p.get_text(strip=True) for p in paragraphs]

    return "\n".join(extracted_elements).strip()

def fetch_article_summary_only(url):
    """進入文章抓取摘要"""
    try:
        # 隨機延遲，避免被鎖
        time.sleep(1) 
        resp = requests.get(url, headers=HEADERS, timeout=15)
        if resp.status_code != 200: return None
            
        soup = BeautifulSoup(resp.content, "html.parser")
        summary_text = extract_case_summary(soup)
        
        if len(summary_text) < 50: 
            return None

        return {
            "doc_id": str(uuid.uuid4()),
            "source": "The DFIR Report",
            "url": url,
            "content": summary_text
        }

    except Exception as e:
        print(f"   ⚠️ 抓取失敗 {url}: {e}")
        return None

def main():
    print(f"📂 目標存檔路徑: {OUTPUT_FILE}")
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    
    # 讀取已存在的網址，避免重複抓取 (這樣你可以直接執行，不用刪掉舊檔)
    processed_urls = set()
    if OUTPUT_FILE.exists():
        with open(OUTPUT_FILE, "r", encoding="utf-8") as f:
            for line in f:
                try:
                    rec = json.loads(line)
                    processed_urls.add(rec.get("url"))
                except: pass
    
    print(f"📚 資料庫已有 {len(processed_urls)} 篇。開始繼續爬取...")

    new_count = 0
    with open(OUTPUT_FILE, "a", encoding="utf-8") as f:
        for page in range(1, MAX_PAGES + 1):
            links = get_article_links_from_page(page)
            
            # 如果回傳 None，代表頁面沒了，安全退出
            if links is None: 
                print("🛑 所有頁面已爬取完畢。")
                break
            
            if not links: continue
                
            print(f"   ↳ 第 {page} 頁，找到 {len(links)} 篇...")
            
            for url in links:
                if url in processed_urls: 
                    # print(f"      ⏭️  已存在，跳過。") 
                    continue
                
                print(f"      📥 分析摘要: {url}")
                record = fetch_article_summary_only(url)
                
                if record:
                    f.write(json.dumps(record, ensure_ascii=False) + "\n")
                    f.flush()
                    processed_urls.add(url)
                    new_count += 1
                else:
                    print(f"      ⚠️  無法提取摘要，跳過。")

    print(f"\n✅ 任務完成！本次新增 {new_count} 篇，總計 {len(processed_urls)} 篇。")
    print(f"💾 檔案位置: {OUTPUT_FILE}")

if __name__ == "__main__":
    main()