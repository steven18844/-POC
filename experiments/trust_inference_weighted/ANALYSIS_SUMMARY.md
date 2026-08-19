# Trust Inference Weighted 實驗重點整理

## 資料位置

- 實驗輸出資料夾：`experiments/trust_inference_weighted`
- 產生程式：`src/weighted_threat_matcher.py`
- 主要輸出：
  - `comparison_rankings.json`
  - `baseline_jaccard_rankings.json`
  - `weighted_jaccard_rankings.json`
  - `topk_hit_rate.csv`
  - `topk_relevance_hit_rate.csv`
  - `top5_comparison_summary.csv`

## 核心結論

Baseline Jaccard 和 Weighted Jaccard 在這批資料上的排名結果完全相同。

兩種方法的 Top-1、Top-3、Top-5 hit rate 都是 `10/10 = 100%`，但這不代表 weighted 方法已經證明更好。這批測試資料太單一，10 筆 LOG 的 gold TTP 都相同，且候選 CTI 排名也完全一致。

## 實驗資料摘要

- LOG gold 數量：10 筆
- CTI validated docs 數量：191 篇
- 每筆 LOG 匹配到的 CTI 候選數：7 篇
- 每筆 LOG 的 gold TTP set 都相同：
  - `T1021.004`
  - `T1110`

## Top-5 排名摘要

每筆 LOG 的 Top-5 結果都一樣。

| Rank | CTI ID | Baseline Score | Weighted Score | Overlap TTP |
|---:|---:|---:|---:|---|
| 1 | 76 | 0.1429 | 0.1364 | `T1110` |
| 2 | 179 | 0.1250 | 0.1250 | `T1110` |
| 3 | 174 | 0.1111 | 0.1071 | `T1021.004` |
| 4 | 14 | 0.0909 | 0.0882 | `T1021.004` |
| 5 | 22 | 0.0909 | 0.0857 | `T1021.004` |

## Hit Rate 結果

`topk_hit_rate.csv` 顯示：

| Method | K | Hits | Evaluated Logs | Hit Rate |
|---|---:|---:|---:|---:|
| baseline_jaccard | 1 | 10 | 10 | 1.0 |
| baseline_jaccard | 3 | 10 | 10 | 1.0 |
| baseline_jaccard | 5 | 10 | 10 | 1.0 |
| weighted_jaccard | 1 | 10 | 10 | 1.0 |
| weighted_jaccard | 3 | 10 | 10 | 1.0 |
| weighted_jaccard | 5 | 10 | 10 | 1.0 |

`topk_relevance_hit_rate.csv` 也顯示 baseline 和 weighted 在 Top-1、Top-3、Top-5 都是 `1.0`。

## 流程怎麼運作

1. 載入 CTI validated TTP 資料：`src/cti_validate_rank.jsonl`
2. 載入 LOG gold TTP：`experiments/ablation/gold/log_gold.jsonl`
3. 載入 MITRE ATT&CK enterprise bundle：`data/cti/enterprise-attack/enterprise-attack.json`
4. 從 MITRE tactic 對應 stage，並給不同權重：
   - initial：`1.0`
   - middle：`1.5`
   - final：`2.0`
   - unknown：`1.0`
5. 對每筆 LOG 和每篇 CTI 計算 TTP overlap。
6. 只保留有 overlap 的 CTI 作為候選。
7. 計算兩種分數：
   - Baseline Jaccard：`|intersection| / |union|`
   - Weighted Jaccard：`sum(weighted intersection) / sum(weighted union)`
8. 產生兩種排序：
   - baseline ranking：優先看 `jaccard_score`
   - weighted ranking：優先看 `weighted_jaccard_score`
9. 計算 Top-K hit rate。

## 為什麼 Weighted 沒有改變排序

這批資料中，實際 overlap 到的 TTP 只有：

- `T1110`
- `T1021.004`

這兩個 TTP 在 MITRE stage 權重中都被歸為 middle，權重都是 `1.5`。

因此 weighted Jaccard 雖然會重新計算分數，但因為重疊 TTP 權重相同，排序結果不會改變。

## 重要限制

- 測試集只有 10 筆 LOG，樣本很小。
- 10 筆 LOG 的 gold TTP 完全相同，缺乏多樣性。
- Top-K hit rate 為 100%，主要反映這批資料很容易被 overlap 規則命中。
- `log_most_relevant_cti_gold.jsonl` 是 rule-based annotation，不是獨立人工標註。
- 目前結果只能說 weighted 方法在這批資料上沒有退步，不能證明 weighted 方法比 baseline 更好。

## 建議後續驗證

- 使用更多不同 TTP 組合的 LOG 測試資料。
- 加入包含 initial、middle、final 不同 stage TTP 的樣本。
- 使用獨立人工標註的 most relevant CTI 作為 evaluation gold。
- 比較 weighted ranking 是否能在更複雜的 TTP overlap 情境下改善 Top-K 排名。
