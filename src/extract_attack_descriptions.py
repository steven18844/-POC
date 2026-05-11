import argparse
import json
import re
from pathlib import Path
from typing import Any, Dict, List


MITRE_LINK_PATTERN = re.compile(
    r"\[([^\]]+)\]\((https?://attack\.mitre\.org/[^\)]+)\)"
)
CITATION_PATTERN = re.compile(r"\(Citation:[^\)]*\)")


def load_stix_objects(stix_path: Path) -> List[Dict[str, Any]]:
    with stix_path.open("r", encoding="utf-8") as f:
        data = json.load(f)
    return data["objects"]


def strip_mitre_links(text: str) -> str:
    return MITRE_LINK_PATTERN.sub(r"\1", text)


def remove_citations(text: str) -> str:
    return CITATION_PATTERN.sub("", text)


def normalize_description(text: str) -> str:
    cleaned = str(text or "").strip()
    cleaned = strip_mitre_links(cleaned)
    cleaned = remove_citations(cleaned)
    cleaned = " ".join(cleaned.split())
    cleaned = re.sub(r"\s+([.,;:!?])", r"\1", cleaned)
    return cleaned.strip()


def extract_attack_descriptions(objects: List[Dict[str, Any]]) -> List[str]:
    descriptions: List[str] = []

    for obj in objects:
        if obj.get("type") != "relationship":
            continue
        if obj.get("relationship_type") != "uses":
            continue

        target_ref = obj.get("target_ref", "")
        if not isinstance(target_ref, str) or not target_ref.startswith("attack-pattern--"):
            continue

        cleaned = normalize_description(obj.get("description", ""))
        if cleaned:
            descriptions.append(cleaned)

    return descriptions


def parse_args() -> argparse.Namespace:
    base_dir = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(
        description="Extract natural-language attack descriptions from ATT&CK STIX procedure examples.",
    )
    parser.add_argument(
        "--stix-path",
        type=Path,
        default=base_dir / "data/cti/enterprise-attack/enterprise-attack.json",
        help="Path to enterprise-attack.json",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=base_dir / "src/cti_attack_descriptions.jsonl",
        help="Output JSONL path",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=0,
        help="Optional limit for preview/debug (0 = all)",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    objects = load_stix_objects(args.stix_path)
    descriptions = extract_attack_descriptions(objects)

    if args.limit > 0:
        descriptions = descriptions[:args.limit]

    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", encoding="utf-8") as f:
        for description in descriptions:
            row = {"attack_description": description}
            f.write(json.dumps(row, ensure_ascii=False) + "\n")

    print(f"[OK] extracted descriptions: {len(descriptions)}")
    print(f"[OK] output: {args.out}")
    print("[OK] sample:")
    for description in descriptions[:5]:
        print(f"  - {description[:140]}")


if __name__ == "__main__":
    main()
