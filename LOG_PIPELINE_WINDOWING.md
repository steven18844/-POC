# Log Pipeline Windowing 說明

這份文件說明目前 `CTI-TTP-PIPELINE` 中 log 分析流程的切法、各腳本功能、輸入輸出，以及實際執行順序。

## 目前切法

目前 log 不是單純每 50 行切一次，而是採用：

```text
視窗大小：50 行
位移步長：25 行
```

也就是：

```text
batch 1：1-50
batch 2：26-75
batch 3：51-100
batch 4：76-125
batch 5：101-150
...
```

這種切法可以理解成「50 行視窗，重疊 25 行」。

目的：

```text
降低攻擊行為剛好被切在兩個 batch 中間，導致上下文不完整的問題。
```

例如攻擊行為落在第 45-60 行：

```text
原本 50 行切法：
1-50 只看到前半
51-100 只看到後半

現在重疊切法：
26-75 可以完整看到第 45-60 行
```

## 各腳本功能

### 1. `src/LOG/wazuh_bridge.py`

功能：

```text
讀取原始 log，依照 50 行視窗、25 行位移切成 batch，
寫入 replay log，等待 Wazuh 分析，再把 Wazuh 結果存成 JSON。
```

重要設定：

```python
BATCH_SIZE = 50
STRIDE_SIZE = 25
```

輸入：

```text
data/OpenSSH_2k.log
```

輸出：

```text
src/LOG/wazuh_analysis_result.json
```

輸出資料會包含：

```json
{
  "batch_id": 1,
  "start_line": 1,
  "end_line": 50,
  "window_group": "base",
  "window_size": 50,
  "stride_size": 25,
  "input_logs": ["..."],
  "wazuh_analysis": ["..."]
}
```

欄位說明：

```text
batch_id：第幾個 batch
start_line：此 batch 對應原始 log 的起始行
end_line：此 batch 對應原始 log 的結束行
window_group：base 或 offset
window_size：每個視窗大小，目前為 50
stride_size：每次位移行數，目前為 25
input_logs：此 batch 的原始 log
wazuh_analysis：Wazuh 對此 batch 偵測出的提示或規則結果
```

### 2. `src/LOG/log_extractor.py`

功能：

```text
讀取 Wazuh 結果與 raw logs，
交給 LLM 產生 log 敘述與攻擊行為句子。
```

輸入：

```text
src/LOG/wazuh_analysis_result.json
```

輸出：

```text
src/LOG/log_context_action.jsonl
```

輸出範例：

```json
{
  "batch_id": 1,
  "start_line": 1,
  "end_line": 50,
  "window_group": "base",
  "llm_context": "Source IP ... performed multiple failed SSH login attempts...",
  "llm_actions": [
    "Source IP 112.95.230.3 performed high-volume authentication attempts on root user."
  ]
}
```

### 3. `src/LOG/log_actions_to_candidates.py`

功能：

```text
把 LLM 抽出的攻擊行為句子轉成 MITRE ATT&CK 候選技術。
```

這支腳本沒有改切法邏輯，仍然依照 `batch_id` 處理。

輸入：

```text
src/LOG/log_context_action.jsonl
```

輸出：

```text
src/LOG/log_action_candidates.jsonl
```

輸出範例：

```json
{
  "batch_id": 1,
  "action_idx": 1,
  "action_text": "Source IP ... performed brute force attempts.",
  "top_k": [
    {
      "technique_id": "T1110",
      "score": 0.5
    }
  ],
  "vote": {
    "T1110": 1
  }
}
```

### 4. `src/LOG/log_candidate_set.py`

功能：

```text
把同一個 batch 中多個 action 的候選 TTP 統整成排名清單。
```

輸入：

```text
src/LOG/log_action_candidates.jsonl
```

輸出：

```text
src/LOG/log_candidates_set.jsonl
```

輸出範例：

```json
{
  "batch_id": 1,
  "technique_scores": {
    "T1110": 4,
    "T1078": 2
  },
  "ranked_techniques": ["T1110", "T1078"]
}
```

### 5. `src/LOG/log_validator.py`

功能：

```text
讀取 log narrative 與候選 TTP，
由 LLM validator 判斷哪些 TTP 確實被 log 支持。
```

輸入：

```text
src/LOG/log_context_action.jsonl
src/LOG/log_candidates_set.jsonl
```

輸出：

```text
src/LOG/log_validate_rank.jsonl
```

輸出範例：

```json
{
  "batch_id": 1,
  "start_line": 1,
  "end_line": 50,
  "window_group": "base",
  "validated_ttp_list": [
    {
      "technique_id": "T1110",
      "reason": "Logs show multiple failed login attempts from a single IP."
    }
  ]
}
```

### 6. `src/LOG/merge_validation_windows.py`

功能：

```text
把相鄰 2 或 3 個 batch 的 validator 結果取聯集。
```

用途：

```text
如果同一段攻擊在相鄰 batch 中被不同視窗捕捉到，
可以把這些相鄰結果合併，減少漏掉 TTP 的機率。
```

輸入：

```text
src/LOG/log_validate_rank.jsonl
```

輸出：

```text
src/LOG/log_validate_merged.jsonl
```

執行範例：

```bash
python3 src/LOG/merge_validation_windows.py --span 3
```

`--span 3` 代表每次取相鄰 3 個 batch 做聯集。

例如：

```text
batch 1：1-50
batch 2：26-75
batch 3：51-100
```

會合併成：

```text
batch 1 + batch 2 + batch 3
```

輸出範例：

```json
{
  "anchor_batch_id": 2,
  "member_batch_ids": [1, 2, 3],
  "start_line": 1,
  "end_line": 100,
  "merged_ttp_list": [
    {
      "technique_id": "T1110",
      "reasons": [
        "Logs show multiple failed login attempts from a single IP."
      ],
      "source_batches": [1, 2]
    }
  ]
}
```

## 建議執行順序

一個 batch 的基本流程：

```bash
python3 src/LOG/wazuh_bridge.py
python3 src/LOG/log_extractor.py --batch <batch_id>
python3 src/LOG/log_actions_to_candidates.py --batch <batch_id>
python3 src/LOG/log_candidate_set.py --batch <batch_id>
python3 src/LOG/log_validator.py --batch <batch_id>
```

所有 batch 都驗證完後，再執行合併：

```bash
python3 src/LOG/merge_validation_windows.py --span 3
```

## 與原本流程的差異

原本：

```text
1-50
51-100
101-150
...
```

現在：

```text
1-50
26-75
51-100
76-125
101-150
...
```

差異：

```text
原本每個 batch 互不重疊，攻擊容易剛好被切在邊界。
現在每個 batch 重疊 25 行，比較容易保留完整攻擊上下文。
```

代價：

```text
batch 數量約為原本 2 倍，因此 Wazuh、LLM、validator 的處理成本也會增加。
```

## 結論

目前程式採用：

```text
50 行視窗 + 25 行位移
```

這是為了在不把 batch 拉得太大的情況下，盡量減少攻擊行為被固定邊界切斷的問題。

