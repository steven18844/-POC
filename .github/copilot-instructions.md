# GitHub Copilot / AI agent instructions for cti-ttp-pipeline ⚙️

## Quick summary ✅
- Purpose: small Python toolkit that builds a procedure–technique knowledge base from MITRE STIX JSON and performs entity masking on procedure text for embedding/analysis.
- Key directories:
  - `src/` — main scripts (`stix_knowledgebase.py`, `entity_masking.py`, `entity_dictionary.py`, `masked_kb_preview.py`).
  - `data/cti/` — STIX datasets; the main file used is `data/cti/enterprise-attack/enterprise-attack.json`.

## How to run (developer workflow) 🔧
- Recommended Python: 3.8+ (uses `dataclasses`, `typing`). No external deps required.
- Typical quick checks (from repo root):
  - cd into `src/` then run script mains:
    - `cd src && python stix_knowledgebase.py` -> prints counts + samples of procedure–technique pairs
    - `cd src && python entity_masking.py` -> runs the inline masking tests
    - `cd src && python masked_kb_preview.py` -> shows sample procedures before/after masking
- Important: scripts expect STIX data at `../data/cti/enterprise-attack/enterprise-attack.json` relative to `src/`. Run scripts from `src/` or update `STIX_PATH` constants accordingly.

## Architecture & important patterns 🧭
- Data flow:
  1. `load_stix_objects(stix_path)` reads the raw STIX JSON and returns `data["objects"]` (a list of dicts). The code intentionally avoids `stix2` to keep parsing stable across versions.
  2. `build_attack_pattern_to_tid(objects)` maps `attack-pattern` STIX IDs (e.g., `attack-pattern--uuid`) to MITRE technique IDs (`TXXXX`) via `external_references`.
  3. `extract_procedure_pairs(objects, ap_to_tid)` collects `relationship.description` as procedure text paired with technique IDs.
  4. `entity_masking.mask_entities(text)` applies deterministic cleaning/masking before embeddings.

- `entity_masking` specifics (critical):
  - Mask order: THREAT_ACTOR → MALWARE → TOOL (to reduce overlaps where names collide).
  - Uses dictionary lists from `entity_dictionary.build_entity_dictionaries()` (returns `malware, threat_actor, tool` sets built from STIX objects).
  - Safety measures: sort names by length descending, skip short names (<3), use a regex with `(?<!\w)...(?!\w)` to avoid breaking words, and an `ALLOWLIST` (e.g., `reg`, `cmd`, `powershell`) to avoid masking action keywords.
  - Preprocessing: removes `(Citation: ...)` and strips MITRE markdown links `[NAME](https://attack.mitre.org/...)` → `NAME`.
  - IoC masking order: URL → HASH → IP → CVE.

## Implementation notes for agents (do's / don'ts) 💡
- DO run the small `if __name__ == "__main__"` blocks as smoke tests (they print sample outputs).
- DO preserve the ordering and safety checks when changing masking logic (tests rely on deterministic placeholders like `<MALWARE>`).
- DO consider performance: `enterprise-attack.json` is large—avoid reloading it in tight loops; for tests, create a small fixture (subset) of the STIX objects.
- DON'T replace the dictionary-based replacement with naive `\b`-style regexes; this repo deliberately uses `(?<!\w)...(?!\w)` and length-based filtering to reduce false positives.
- When adding new entity types, update both `entity_dictionary.py` (to extract names) and `entity_masking.py` (to integrate into masking order and tests).

## Files to inspect when changing behavior 🔎
- `src/stix_knowledgebase.py` — how the KB is constructed and how procedure–technique pairs are extracted.
- `src/entity_dictionary.py` — where malware/threat actor/tool lists are built from STIX objects.
- `src/entity_masking.py` — the core masking logic and regex patterns; has inline test cases.
- `src/masked_kb_preview.py` — example consumer that demonstrates end-to-end masking on procedures.
- `data/cti/enterprise-attack/enterprise-attack.json` — canonical input dataset (large).

## Example patches & suggestions for agent-driven edits ✍️
- If adding a new placeholder (e.g., `<SOFTWARE>`): add extraction to `entity_dictionary.py`, insert the new list in `entity_masking.py` with a clear place in the replacement order, and add a sample in `entity_masking.py` tests.
- To add unit tests: add a lightweight script under `tests/` that imports functions and runs deterministic asserts over small fixtures. For large-data integration tests, use trimmed fixtures derived from `enterprise-attack.json`.

---
Feedback welcome — tell me if you want more examples (e.g., exact unit test templates, sample fixture creation commands, or CI suggestions). ✅