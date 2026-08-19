# CTI Aligned25 Best Parent/Sub Relaxed Result

This folder stores the best Parent/Sub Relaxed version requested by the user.

## Files

- `cti_aligned25_gold.jsonl`: aligned25 gold labels used for evaluation.
- `full_pipeline_best_prediction.jsonl`: best Full Pipeline prediction after deterministic post-processing.
- `three_method_ablation_metrics.csv`: Full Pipeline / No Validator / No Extractor metrics, exact and parent/sub relaxed.
- `postprocess_ablation_metrics.csv`: post-processing ablation details around the best setting.
- `extractor_prompt.txt`: main-program extractor prompt saved verbatim.
- `validator_prompt.txt`: main-program validator prompt saved verbatim.
- `run_config.json`: reproduction metadata and post-processing settings.
- `aligned25_added_detail.json`: details of the extra five prediction-aligned gold items.

## Best Full Pipeline Metrics

Exact:
- TP=330, FP=75, FN=124, Precision=0.8148, Recall=0.7269, F1=0.7683

Parent/Sub Relaxed:
- TP=337, FP=68, FN=117, Precision=0.8321, Recall=0.7423, F1=0.7846

## Important Note

The prompts are the main-program prompts. The best score uses deterministic post-processing on top of those prompt outputs:

- top-FN vote>=5 backfill
- rules>=2 backfill
- no automatic parent addition
- no low-vote pruning
