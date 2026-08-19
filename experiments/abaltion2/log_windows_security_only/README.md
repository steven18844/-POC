# Windows Security-only LOG Selected Bundle

Selected run:
`windows_security_only_v8_windows_prompt_lexical_v2`

Model: `llama3.1:8b`

Best reported result uses Parent-level matching, where a parent technique and
its sub-techniques are normalized to the same parent:

- Precision: `0.6111111111111112`
- Recall: `0.8461538461538461`
- F1: `0.7096774193548387`

Exact result:

- Precision: `0.5675675675675675`
- Recall: `0.8076923076923077`
- F1: `0.6666666666666666`

Experiment conditions:

- 1,000 synthetic Windows Security Event Log lines.
- 20 windows: 18 attack windows and 2 benign controls.
- `Channel="Security"` and
  `Provider="Microsoft-Windows-Security-Auditing"` only.
- Gold v2 was audited against the project-local 2025 Enterprise ATT&CK STIX.
- No scenario tags, `Action` labels, ATT&CK IDs, or Gold labels were visible to
  the model.
- FAISS remained per-action top-5 and window top-10.
- Windows Lexical Candidates supplemented the candidate list but did not
  directly become final predictions; the LLM Validator still selected final
  TTPs.

Files:

- `gold/windows_security_only_gold_v2_audited.jsonl`
- `prompts/windows_action_extractor_prompt_v8.txt`
- `prompts/windows_translator_prompt.txt`
- `prompts/windows_validator_prompt.txt`
- `prompts/windows_lexical_candidate_rules_v2.md`
- `metrics/security_only_strict_metrics.csv`
- `metrics/security_only_per_item.jsonl`
- `predictions/log_full.jsonl`
- `intermediate/log_context_action.jsonl`
- `intermediate/log_action_candidates.jsonl`
- `intermediate/log_candidates_set.jsonl`
- `source/windows_security_only_1k.log`
- `source/windows_security_only_batches.json`
- `source/scenario_manifest_private.jsonl`
- `source/run_security_only_experiment.py`
- `source/run_lexical_candidate_ablation.py`

The `0.7097` F1 must be described as Parent-level F1. The exact F1 for the
same predictions is `0.6667`.
