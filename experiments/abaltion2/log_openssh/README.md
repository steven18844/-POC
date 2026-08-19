# OpenSSH LOG Ablation Bundle

Selected run: `experiments/ablation/log_openssh_mild_improved_over70`

Requested Full Pipeline exact row:

- Precision: `0.7272727272727273`
- Recall: `0.8`
- F1: `0.761904761904762`

Included methods in `metrics/metrics_all_methods_exact.csv`:

- Full Pipeline
- No Validator
- No Translator
- No Extractor

Files:

- `gold/log_gold.jsonl`
- `prompts/mild_translator_prompt.txt`
- `prompts/mild_action_extractor_prompt.txt`
- `prompts/mild_raw_action_extractor_prompt.txt`
- `prompts/mild_validator_prompt.txt`
- `metrics/metrics_all_methods_exact.csv`
- `metrics/metrics_parent_level_all_methods.csv`
- `predictions/log_full_pipeline_prediction.jsonl`
- `predictions/log_no_validator_prediction.jsonl`
- `predictions/log_no_translator_prediction.jsonl`
- `predictions/log_no_extractor_prediction.jsonl`
- `intermediate/` candidate/action/context files
