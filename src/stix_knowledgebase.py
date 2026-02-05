# src/stix_knowledgebase.py
"""
對應論文位置：Knowledge Base Construction
目的：從 enterprise-attack.json 抽出
( procedure text = relationship.description ) -> ( technique ID = Txxxx / Txxxx.yyy )
"""

import json
from dataclasses import dataclass
from typing import Dict, List, Any


@dataclass
class ProcedureRecord:
    procedure: str
    technique_id: str
    technique_stix_id: str


def load_stix_objects(stix_path: str) -> List[Dict[str, Any]]:
    """
    為什麼這樣做：
    - 不依賴 stix2 的 query/filter API（不同版本容易踩雷）
    - 直接讀 JSON objects，做 type 判斷，穩定可控
    """
    with open(stix_path, "r", encoding="utf-8") as f:
        data = json.load(f)
    return data["objects"]


def build_attack_pattern_to_tid(objects: List[Dict[str, Any]]) -> Dict[str, str]:
    """
    論文對應：把 attack-pattern 的 STIX ID 轉成 Technique ID (external_id)
    因為 relationship.target_ref 指向的是 attack-pattern--UUID，不是 T1059 這種 ID。
    """
    mapping: Dict[str, str] = {}

    for obj in objects:
        if obj.get("type") != "attack-pattern":
            continue

        stix_id = obj.get("id")
        if not stix_id:
            continue

        for ref in obj.get("external_references", []):
            if ref.get("source_name") == "mitre-attack":
                ext_id = ref.get("external_id")
                if ext_id and ext_id.startswith("T"):
                    mapping[stix_id] = ext_id
                    break

    return mapping


def extract_procedure_pairs(
    objects: List[Dict[str, Any]],
    ap_to_tid: Dict[str, str],
) -> List[ProcedureRecord]:
    """
    論文對應：
    - relationship.description 作為 procedure（程序級攻擊行為描述）
    - relationship.target_ref 對應到 attack-pattern → technique_id
    """
    out: List[ProcedureRecord] = []

    for obj in objects:
        if obj.get("type") != "relationship":
            continue

        desc = obj.get("description")
        if not desc:
            continue

        target_ref = obj.get("target_ref", "")
        if not isinstance(target_ref, str) or not target_ref.startswith("attack-pattern--"):
            continue

        technique_id = ap_to_tid.get(target_ref)
        if not technique_id:
            continue

        out.append(
            ProcedureRecord(
                procedure=desc.strip(),
                technique_id=technique_id,
                technique_stix_id=target_ref,
            )
        )

    return out


if __name__ == "__main__":
    stix_path = "../data/cti/enterprise-attack/enterprise-attack.json"

    objects = load_stix_objects(stix_path)
    ap_to_tid = build_attack_pattern_to_tid(objects)
    records = extract_procedure_pairs(objects, ap_to_tid)

    print(f"[KB] total STIX objects: {len(objects)}")
    print(f"[KB] attack-pattern count: {len(ap_to_tid)}")
    print(f"[KB] procedure–technique pairs: {len(records)}")
    print("[KB] sample records:")
    for r in records[:5]:
        one_line = " ".join(r.procedure.split())
        print(f"  - {r.technique_id}: {one_line[:120]}...")
