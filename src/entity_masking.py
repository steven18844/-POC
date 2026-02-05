# src/entity_masking.py
"""
對應論文位置：
(C) Candidate Generator - Entity Masking

目的：
在做 embedding 之前，將 procedure 中的「命名實體」替換為中性 placeholder，
避免干擾語意相似度；同時避免破壞「行為語意」本身。

這份版本一次解決：
1) MITRE markdown link: [NAME](https://attack.mitre.org/...) 先拆出 NAME
2) Citation 內容不參與 embedding（避免來源名稱污染）
3) 字典式遮罩使用安全邊界（避免切碎一般英文單字）
4) 加 allowlist（避免遮掉 reg/cmd/powershell 等行為關鍵字）
5) 替換順序：THREAT_ACTOR → MALWARE → TOOL（降低類別誤判影響）
"""

import re
from typing import Iterable, Tuple

from entity_dictionary import build_entity_dictionaries


# =========================
# 0) 載入 MITRE 官方 entity 名單
# =========================
STIX_PATH = "../data/cti/enterprise-attack/enterprise-attack.json"
MALWARE_NAMES, THREAT_ACTOR_NAMES, TOOL_NAMES = build_entity_dictionaries(STIX_PATH)

# 長名稱優先，避免部分匹配破壞較長名稱
MALWARE_NAMES = sorted(MALWARE_NAMES, key=len, reverse=True)
THREAT_ACTOR_NAMES = sorted(THREAT_ACTOR_NAMES, key=len, reverse=True)
TOOL_NAMES = sorted(TOOL_NAMES, key=len, reverse=True)


# =========================
# 1) 格式型實體（IoC）regex
# =========================
IP_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
URL_PATTERN = re.compile(r"\bhttps?://[^\s]+\b")
HASH_PATTERN = re.compile(
    r"\b[a-fA-F0-9]{32}\b"      # MD5
    r"|\b[a-fA-F0-9]{40}\b"     # SHA1
    r"|\b[a-fA-F0-9]{64}\b"     # SHA256
)
CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)


# =========================
# 2) MITRE markdown link
#    [NAME](https://attack.mitre.org/....) → NAME
# =========================
MITRE_LINK_PATTERN = re.compile(
    r"\[([^\]]+)\]\((https?://attack\.mitre\.org/[^\)]+)\)"
)

def strip_mitre_links(text: str) -> str:
    return MITRE_LINK_PATTERN.sub(r"\1", text)


# =========================
# 3) Citation 移除（embedding 用）
#    (Citation: ....) 這段是來源，不是行為語意核心
# =========================
CITATION_PATTERN = re.compile(r"\(Citation:[^\)]*\)")

def remove_citations(text: str) -> str:
    return CITATION_PATTERN.sub("", text)


# =========================
# 4) 字典式遮罩（安全替換）
# =========================
# 這些是行為語意核心，不應被遮罩（否則會破壞 technique cue）
ALLOWLIST = {
    "reg", "cmd", "bash", "powershell", "pwsh",
    "ssh", "http", "https", "dns",
    "curl", "wget",
    "vssadmin.exe", "vssadmin",
}

def _safe_entity_sub(text: str, names: Iterable[str], placeholder: str) -> str:
    """
    安全替換 entity 名稱：
    - 以「非字元邊界」限制命中，避免切碎一般單字
    - ignorecase：避免大小寫差異
    - 過濾過短 token：降低誤傷風險
    - allowlist：避免遮掉行為關鍵字
    """
    out = text

    for name in names:
        if not name or not isinstance(name, str):
            continue

        n = name.strip()
        if not n:
            continue

        # 超短名稱高風險（常見片段），直接略過
        if len(n) < 3:
            continue

        if n.lower() in ALLOWLIST:
            continue

        # escape 特殊符號，避免 regex 壞掉
        pat = re.escape(n)

        # (?<!\w) / (?!\w) ：確保左右不是字母數字底線
        # 這對含空白/連字號/點的名稱也比 \b 更穩定
        pattern = re.compile(rf"(?<!\w){pat}(?!\w)", re.IGNORECASE)

        out = pattern.sub(placeholder, out)

    return out


def mask_named_entities(text: str) -> str:
    """
    用 MITRE 名單遮罩：
    注意順序：THREAT_ACTOR → MALWARE → TOOL
    原因：
    - group 名稱與 malware 名稱可能重疊，先換 group 比較不容易出現 <MALWARE> Group
    """
    masked = text

    masked = _safe_entity_sub(masked, THREAT_ACTOR_NAMES, "<THREAT_ACTOR>")
    masked = _safe_entity_sub(masked, MALWARE_NAMES, "<MALWARE>")
    masked = _safe_entity_sub(masked, TOOL_NAMES, "<TOOL>")

    return masked


# =========================
# 5) 主流程：embedding 版（乾淨、只留行為）
# =========================
def mask_entities(text: str) -> str:
    """
    給 embedding 用的最乾淨版本：
    0) 移除 Citation（來源雜訊）
    1) 拆 MITRE markdown link
    2) IoC 遮罩（URL/HASH/IP/CVE）
    3) 字典式命名實體遮罩（actor/malware/tool）
    4) 清理多餘空白
    """
    masked = text

    # Citation 是來源，不是行為核心；embedding 前直接移除最乾淨
    masked = remove_citations(masked)

    # 先拆 link，讓 [NAME](...) 變成 NAME，才好命中字典
    masked = strip_mitre_links(masked)

    # IoC：先長/明顯，再短
    masked = URL_PATTERN.sub("<URL>", masked)
    masked = HASH_PATTERN.sub("<HASH>", masked)
    masked = IP_PATTERN.sub("<IP>", masked)
    masked = CVE_PATTERN.sub("<CVE>", masked)

    # 命名實體（靠 MITRE 名單）
    masked = mask_named_entities(masked)

    # 清理空白（避免 remove_citations 留下多空格）
    masked = " ".join(masked.split())
    
    masked = re.sub(r"\.\s*\.", ".", masked)
    return masked

# =========================
# 6) 顏色版：驗證用（與 embedding 版同邏輯）
# =========================
RED = "\033[91m"
RESET = "\033[0m"

PLACEHOLDERS: Tuple[str, ...] = (
    "<URL>", "<IP>", "<HASH>", "<CVE>",
    "<MALWARE>", "<THREAT_ACTOR>", "<TOOL>",
)

def colorize_placeholders(text: str) -> str:
    out = text
    for ph in PLACEHOLDERS:
        out = out.replace(ph, f"{RED}{ph}{RESET}")
    return out

def mask_entities_with_color(text: str) -> str:
    # 顏色版一定要基於同一個 mask_entities，避免結果不一致
    return colorize_placeholders(mask_entities(text))


# =========================
# 7) 自測
# =========================
if __name__ == "__main__":
    tests = [
        "[DEADEYE](https://attack.mitre.org/software/S1052) has encrypted its payload.(Citation: Mandiant APT41)",
        "[FIN7](https://attack.mitre.org/groups/G0046) has used malicious links to lure victims into downloading malware.(Citation: CrowdStrike Carbon Spider August 2021)",
        "During [Operation Wocao](https://attack.mitre.org/campaigns/C0014), the threat actors executed `/c cd /d c:\\windows\\temp\\ & reg query HKEY_CURRENT_USER\\Software\\<username>\\PuTTY\\Sessions\\` ... (Citation: FoxIT Wocao December 2019)",
        "Connects to https://evil.example/ from 192.168.1.10 and exploits CVE-2021-44228 with hash e3b0c44298fc1c149afbf4c8996fb924.",
    ]

    for i, t in enumerate(tests, start=1):
        print(f"\n=== Test {i} ===")
        print("Original:", t)
        print("Masked  :", mask_entities(t))
        print("Colored :", mask_entities_with_color(t))
