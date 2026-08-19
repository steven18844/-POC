# Windows LOG Ablation Bundle

Selected run: `experiments/ablation/model_comparison/llama3_1_8b_windows_log_preview_v5/LOG`

Requested Full Pipeline exact row:

- Precision: `0.6666666666666666`
- Recall: `0.4675324675324675`
- F1: `0.549618320610687`

Included primary method:

- Full Pipeline

The original metrics CSV also contains additional ablation rows, but the requested selected Windows row is Full Pipeline.

Files:

- `gold/windows_log_gold_preview.jsonl`
- `prompts/windows_translator_prompt.txt`
- `prompts/windows_action_extractor_prompt.txt`
- `prompts/windows_raw_action_extractor_prompt.txt`
- `prompts/windows_validator_prompt.txt`
- `metrics/metrics.csv`
- `metrics/metrics_parent_level.csv`
- `predictions/log_full.jsonl`
- `intermediate/log_context_action.jsonl`
- `intermediate/log_action_candidates.jsonl`
- `intermediate/log_candidates_set.jsonl`
- `source/run_windows_log_ablation_preview.py`
- `source/windows_wazuh_preview.json`

Note: Windows gold is deterministic preview gold generated from structured Windows Action/EventID/CommandLine mappings, not human-reviewed final gold.
