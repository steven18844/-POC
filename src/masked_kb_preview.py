# src/masked_kb_preview.py
"""
對應論文位置：
(C) Candidate Generator - Entity Masking on Procedure Corpus

目的：
1. 載入剛剛建立的 MITRE procedure–technique knowledge base
2. 對每一筆 procedure 做 entity masking
3. 印出「遮罩前 / 遮罩後」對照，幫助理解
"""

from stix_knowledgebase import (
    load_stix_objects,
    build_attack_pattern_to_tid,
    extract_procedure_pairs,
)

from entity_masking import mask_entities, mask_entities_with_color


def main():
    # === 1. 從哪裡抓資料（你剛剛做好的 Knowledge Base） ===
    stix_path = "../data/cti/enterprise-attack/enterprise-attack.json"

    objects = load_stix_objects(stix_path)
    ap_to_tid = build_attack_pattern_to_tid(objects)
    records = extract_procedure_pairs(objects, ap_to_tid)

    print(f"[INFO] total procedure records: {len(records)}\n")

    # === 2. 示範前 x 筆 procedure 的遮罩效果 ===
    for idx, record in enumerate(records[:30], start=1):
        original = " ".join(record.procedure.split())
        masked = mask_entities_with_color(original)

        print(f"--- Example {idx} ---")
        print(f"Technique ID : {record.technique_id}")
        print("Original:")
        print(original)
        print("Masked:")
        print(masked)
        print()


if __name__ == "__main__":
    main()
