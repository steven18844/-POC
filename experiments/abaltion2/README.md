# Ablation2 Experiment Bundle

This folder collects the requested ablation experiment artifacts for CTI,
OpenSSH LOG, Windows LOG preview, Web Access LOG, and the selected Windows
Security-only LOG run.

## Layout

- `cti/`: CTI ablation where Full Pipeline parent/sub relaxed Precision is `0.8321` and Recall is `0.7423`.
- `log_openssh/`: OpenSSH LOG ablation where Full Pipeline exact Precision is `0.7273` and Recall is `0.8000`.
- `log_windows/`: Windows LOG preview where Full Pipeline exact Precision is `0.6667` and Recall is `0.4675`.
- `log_web/`: Web Access LOG full-pipeline preview.
- `log_windows_security_only/`: selected leakage-free Security-only Windows
  run using Windows prompt + Lexical Candidates v2. Parent-level Precision is
  `0.6111`, Recall is `0.8462`, and F1 is `0.7097`.
- `summary_metrics.csv`: selected metrics requested for quick comparison.

Each dataset folder is split into:

- `gold/`: gold labels used for scoring.
- `prompts/`: prompts used by the selected experiment.
- `metrics/`: scoring CSV files.
- `predictions/`: prediction outputs for included methods.
- `intermediate/`: candidate/action/context artifacts when available.
- `source/`: source notes, config, or scripts needed to trace how the bundle was produced.

## Notes

- CTI selected score is the `parent_sub_relaxed` row in `cti/metrics/three_method_ablation_metrics.csv`.
- OpenSSH selected score is the exact row in `log_openssh/metrics/metrics_all_methods_exact.csv`.
- Windows selected score is exact Full Pipeline in `log_windows/metrics/metrics.csv`.
- Windows gold is a deterministic preview gold generated from structured Windows log fields and should be treated as preview rather than human-reviewed final gold.
- Windows Security-only uses audited observable Gold v2, includes two benign
  controls, keeps FAISS per-action top-5/window top-10 unchanged, and reports
  Parent-level F1 `0.7097`; its exact F1 is `0.6667`.
