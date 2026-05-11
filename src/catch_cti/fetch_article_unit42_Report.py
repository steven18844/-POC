#!/usr/bin/env python3
# pip install requests beautifulsoup4 lxml tqdm
# pip install trafilatura lxml_html_clean

import re
import json
import time
import hashlib
import requests
import trafilatura

from datetime import datetime
from bs4 import BeautifulSoup
from urllib.parse import urlparse
from tqdm import tqdm
from xml.etree import ElementTree as ET

BASE = "https://unit42.paloaltonetworks.com"

SITEMAP_CANDIDATES = [
    f"{BASE}/sitemap_index.xml",
    f"{BASE}/post-sitemap.xml",
    f"{BASE}/page-sitemap.xml",
    f"{BASE}/sitemap.xml",
]

HEADERS = {
    "User-Agent": "Unit42ThreatResearchCollector/1.0 contact: your-email@example.com"
}

OUT_JSONL = "unit42_threat_research_2024_2026.jsonl"
OUT_URLS = "unit42_threat_research_urls_2024_2026.txt"

REQUEST_DELAY = 1.0
TIMEOUT = 30

START_DATE = datetime(2024, 1, 1)
END_DATE = datetime(2026, 12, 31)


def fetch(url):
    r = requests.get(url, headers=HEADERS, timeout=TIMEOUT)
    r.raise_for_status()
    return r.text


def sha256_text(text):
    return hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest()


def parse_date(s):
    if not s:
        return None

    try:
        return datetime.fromisoformat(
            s.replace("Z", "+00:00")
        ).replace(tzinfo=None)
    except Exception:
        return None


def parse_published_date(s):
    if not s:
        return None

    try:
        return datetime.strptime(s, "%B %d, %Y")
    except Exception:
        return None


def parse_sitemap_xml(xml_text):
    items = []

    root = ET.fromstring(xml_text)

    ns = ""
    if root.tag.startswith("{"):
        ns = root.tag.split("}")[0] + "}"

    if root.tag.endswith("sitemapindex"):

        for sm in root.findall(f".//{ns}sitemap"):

            loc = sm.find(f"{ns}loc")

            if loc is not None and loc.text:
                items.append(("sitemap", loc.text.strip(), None))

    elif root.tag.endswith("urlset"):

        for u in root.findall(f".//{ns}url"):

            loc = u.find(f"{ns}loc")
            lastmod = u.find(f"{ns}lastmod")

            url = (
                loc.text.strip()
                if loc is not None and loc.text
                else None
            )

            lastmod_text = (
                lastmod.text.strip()
                if lastmod is not None and lastmod.text
                else None
            )

            lastmod_dt = parse_date(lastmod_text)

            if not url:
                continue

            if lastmod_dt:

                if START_DATE <= lastmod_dt <= END_DATE:
                    items.append(("url", url, lastmod_text))

            else:
                # 沒有 lastmod 也保留
                items.append(("url", url, None))

    return items


def collect_urls_from_sitemaps():

    seen_sitemaps = set()
    seen_urls = set()
    queue = []

    for sm in SITEMAP_CANDIDATES:
        try:
            fetch(sm)
            queue.append(sm)
        except Exception:
            pass

    while queue:

        sitemap_url = queue.pop(0)

        if sitemap_url in seen_sitemaps:
            continue

        seen_sitemaps.add(sitemap_url)

        try:
            xml_text = fetch(sitemap_url)
            items = parse_sitemap_xml(xml_text)

        except Exception as e:
            print(f"[!] sitemap failed: {sitemap_url} :: {e}")
            continue

        for kind, loc, lastmod in items:

            if kind == "sitemap":

                if loc not in seen_sitemaps:
                    queue.append(loc)

            else:

                if loc.startswith(BASE):
                    seen_urls.add(loc)

        time.sleep(REQUEST_DELAY)

    return sorted(seen_urls)


def is_probable_article_url(url):

    path = urlparse(url).path.strip("/")

    if not path:
        return False

    excluded_prefixes = (
        "category/",
        "tag/",
        "author/",
        "page/",
        "tools/",
        "about-us",
        "threat-research-center",
    )

    if path.startswith(excluded_prefixes):
        return False

    if "." in path.split("/")[-1]:
        return False

    return True


def html_has_threat_research(html):

    soup = BeautifulSoup(html, "html.parser")
    text = soup.get_text(" ", strip=True)

    return (
        "Categories:" in text and "Threat Research" in text
    ) or (
        "Threat Research" in text and "Related Unit 42 Topics" in text
    )


def extract_metadata(html, url):

    soup = BeautifulSoup(html, "html.parser")

    title = None

    h1 = soup.find("h1")

    if h1:
        title = h1.get_text(" ", strip=True)

    published = None

    m = re.search(
        r"Published:\s*([A-Za-z]+\s+\d{1,2},\s+\d{4})",
        soup.get_text(" ", strip=True)
    )

    if m:
        published = m.group(1)

    categories = []
    tags = []

    text = soup.get_text(" ", strip=True)

    cat_match = re.search(
        r"Categories:\s*(.*?)\s*Tags:",
        text
    )

    if cat_match:
        categories = [
            x.strip()
            for x in re.split(r"\s{2,}|,", cat_match.group(1))
            if x.strip()
        ]

    tag_match = re.search(
        r"Tags:\s*(.*?)\s*Share",
        text
    )

    if tag_match:
        tags = [
            x.strip()
            for x in re.split(r"\s{2,}|,", tag_match.group(1))
            if x.strip()
        ]

    return {
        "title": title,
        "url": url,
        "published": published,
        "categories": categories,
        "tags": tags,
    }


def extract_iocs(text):

    patterns = {
        "ipv4": r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b",

        "sha256": r"\b[a-fA-F0-9]{64}\b",

        "sha1": r"\b[a-fA-F0-9]{40}\b",

        "md5": r"\b[a-fA-F0-9]{32}\b",

        "cve": r"\bCVE-\d{4}-\d{4,7}\b",

        "mitre_attack": r"\bT\d{4}(?:\.\d{3})?\b",

        "domain": r"\b(?:[a-zA-Z0-9-]{1,63}\.)+(?:com|net|org|io|ai|ru|cn|xyz|shop|top|info|biz|cloud|dev|app)\b",
    }

    false_positive_domains = {
        "window.fetch",
        "chrome.cookies",
        "chrome.storage.sync",
        "chrome.proxy",
        "chrome.runtime.oninstalled",
        "chrome.webrequest.oncompleted",
    }

    out = {}

    for k, p in patterns.items():

        values = sorted(
            set(
                re.findall(p, text, flags=re.IGNORECASE)
            )
        )

        if k == "domain":

            values = [
                v.lower()
                for v in values
                if v.lower() not in false_positive_domains
            ]

        out[k] = values

    return out


def parse_article(url):

    html = fetch(url)

    if not html_has_threat_research(html):
        return None

    try:

        downloaded = trafilatura.fetch_url(url)

        main_text = (
            trafilatura.extract(downloaded)
            if downloaded
            else None
        )

    except Exception:
        main_text = None

    if not main_text:

        soup = BeautifulSoup(html, "html.parser")

        for tag in soup(["script", "style", "noscript"]):
            tag.decompose()

        main_text = re.sub(
            r"\s+",
            " ",
            soup.get_text(" ", strip=True)
        )

    meta = extract_metadata(html, url)

    published_dt = parse_published_date(
        meta.get("published")
    )

    if not published_dt:
        return None

    if not (START_DATE <= published_dt <= END_DATE):
        return None

    result = {
        **meta,
        "content_hash": sha256_text(main_text),
        "text": main_text,
        "iocs": extract_iocs(main_text),
    }

    return result


def main():

    print("[+] Collecting URLs from sitemap...")

    all_urls = collect_urls_from_sitemaps()

    article_urls = [
        u for u in all_urls
        if is_probable_article_url(u)
    ]

    print(f"[+] Sitemap URLs: {len(all_urls)}")
    print(f"[+] Probable article URLs: {len(article_urls)}")

    saved = 0
    threat_urls = []

    with open(OUT_JSONL, "w", encoding="utf-8") as f:

        for url in tqdm(article_urls):

            try:

                item = parse_article(url)

                if item is None:
                    continue

                f.write(
                    json.dumps(item, ensure_ascii=False)
                    + "\n"
                )

                threat_urls.append(url)

                saved += 1

                time.sleep(REQUEST_DELAY)

            except Exception as e:

                print(f"[!] failed: {url} :: {e}")

    with open(OUT_URLS, "w", encoding="utf-8") as f:

        for url in threat_urls:
            f.write(url + "\n")

    print(f"[+] Saved Threat Research articles: {saved}")
    print(f"[+] Output: {OUT_JSONL}")
    print(f"[+] URLs: {OUT_URLS}")


if __name__ == "__main__":
    main()