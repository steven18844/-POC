# src/entity_dictionary.py
"""
對應論文位置：
(C) Candidate Generator - Named Entity Masking (Dictionary-based)

目的：
從 MITRE ATT&CK STIX 中抽出：
- malware 名稱
- intrusion-set（APT）名稱
- tool 名稱

作為 entity masking 的「官方名單來源」
"""

import json
from typing import Set, Tuple


def load_stix_objects(stix_path: str):
    with open(stix_path, "r", encoding="utf-8") as f:
        data = json.load(f)
    return data["objects"]


def build_entity_dictionaries(stix_path: str) -> Tuple[Set[str], Set[str], Set[str]]:
    """
    回傳三個 set：
    - malware_names
    - threat_actor_names (intrusion-set)
    - tool_names
    """

    objects = load_stix_objects(stix_path)

    malware_names: Set[str] = set()
    threat_actor_names: Set[str] = set()
    tool_names: Set[str] = set()

    for obj in objects:
        obj_type = obj.get("type")
        name = obj.get("name")

        if not name or not isinstance(name, str):
            continue

        if obj_type == "malware":
            malware_names.add(name)

        elif obj_type == "intrusion-set":
            threat_actor_names.add(name)

        elif obj_type == "tool":
            tool_names.add(name)

    return malware_names, threat_actor_names, tool_names


if __name__ == "__main__":
    stix_path = "../data/cti/enterprise-attack/enterprise-attack.json"

    malware, actors, tools = build_entity_dictionaries(stix_path)

    print(f"Malware names       : {len(malware)}")
    print(f"Threat actor names  : {len(actors)}")
    print(f"Tool names          : {len(tools)}")

    print("\nSample malware:", list(malware)[:5])
    print("Sample actors :", list(actors)[:5])
    print("Sample tools  :", list(tools)[:5])
