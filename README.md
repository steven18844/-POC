# CTI–TTP Pipeline

一套將網路威脅情報（Cyber Threat Intelligence, CTI）與系統日誌（Log）轉換成 MITRE ATT&CK Techniques，並以 TTP 重疊程度進行關聯分析的研究型 Pipeline。

本專案整合本機大型語言模型、SBERT、FAISS、MITRE ATT&CK STIX 與 Wazuh。系統會先從 CTI 文章或 Log 中抽取具體攻擊行為，再搜尋語意相近的 ATT&CK Procedure、產生候選 Technique，最後由 LLM Validator 移除缺乏原文證據的候選結果。

> 本專案目前是研究與實驗原型，不是已完成安全強化的正式產品。實驗結果應連同資料規模、Gold 建立方式與評估口徑一起解讀。

## 專案目標

本專案希望回答以下問題：

1. 能否將非結構化 CTI 文章轉換成標準化 MITRE ATT&CK TTP？
2. 能否將原始系統 Log 轉換成相同的 TTP 表徵？
3. CTI 與 Log 是否能透過共同 TTP 判斷可能的行為關聯？
4. Extractor、Translator、Validator、Normalization 與加權排名分別帶來多少效果？

整體概念如下：

```text
CTI article ──> attack actions ──> candidate TTPs ──> validation ──> CTI TTP set
                                                                      │
                                                                      ├─> overlap / Jaccard ranking
                                                                      │
Raw log ──> Wazuh hints ──> narrative/actions ──> candidates ──> Log TTP set
```

## 核心方法

### MITRE ATT&CK 知識庫

系統從 Enterprise ATT&CK STIX 資料中整理 Technique、Procedure Example 與 Relationship，使用 `sentence-transformers/all-MiniLM-L12-v2` 建立向量，並以 FAISS 儲存及搜尋。

### Entity masking

在語意搜尋前，系統會泛化 IP、URL、Hash、CVE、惡意程式、威脅組織與工具名稱，使向量模型更專注於「做了什麼」，而不是特定實體名稱。

### LLM extraction and validation

專案預設使用 Ollama 的 `llama3.1:8b`：

- Extractor：將長文章或 Log 拆成較細的攻擊行為。
- Translator：將半結構化 Log 整理成可供 TTP Mapping 使用的敘事。
- Validator：重新檢查原文證據，排除只有語意相似但未被內容支持的候選 TTP。

### CTI–Log 關聯

基本方法使用集合交集與 Jaccard Score：

```text
Jaccard(A, B) = |A ∩ B| / |A ∪ B|
```

專案也提供依 ATT&CK 攻擊階段加權的 Weighted Jaccard 實驗。

## 專案結構

```text
cti-ttp-pipeline/
├── data/                              # CTI、Log 與 MITRE ATT&CK STIX 資料
├── src/                               # 正式 Pipeline 與目前輸出
│   ├── LOG/                           # Log Pipeline
│   ├── catch_cti/                     # CTI 文章收集程式
│   └── vector_store_sbert/            # FAISS 索引與 Metadata
├── experiments/
│   ├── abaltion2/                     # 整理後的精選實驗成果
│   ├── avg-cost/                      # 執行時間與成本測量
│   └── trust_inference_weighted/      # Jaccard 與 Weighted Jaccard 比較
├── LOG_WINDOW_COVERAGE_COMPARISON.md  # Log Window 涵蓋率實驗
└── README.md
```

## 安裝需求

建議環境：

- Python 3.10+
- Ollama
- `llama3.1:8b`
- MITRE ATT&CK STIX 資料
- Wazuh / OpenSearch 或 Elasticsearch（只有 Wazuh Bridge 需要）

主要 Python 套件：

```text
beautifulsoup4
faiss-cpu
httpx
numpy
requests
sentence-transformers
torch
tqdm
urllib3
```

建立環境的參考指令：

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install beautifulsoup4 faiss-cpu httpx numpy requests sentence-transformers torch tqdm urllib3
```

安裝並準備 Ollama 模型：

```bash
ollama pull llama3.1:8b
ollama serve
```

## 環境變數

LLM 程式預設連線到本機 Ollama：

```text
http://127.0.0.1:11434/api/chat
```

遠端 Ollama 可以設定：

```bash
export OLLAMA_URL="http://<ollama-host>:11434/api/chat"
export OLLAMA_HOST="http://<ollama-host>:11434"
```

Wazuh Bridge 使用：

```bash
export WAZUH_API_URL="https://<wazuh-host>:9200/wazuh-alerts-*/_search"
export WAZUH_USER="<username>"
export WAZUH_PASS="<password>"
```

不要將真實密碼、Token 或私人服務位址寫入程式或提交到 Git。`.env` 已由 `.gitignore` 排除。

## 建立 ATT&CK 向量知識庫

Repository 已包含現有 FAISS 索引。如需重新建立，請由 `src/` 執行，因為部分舊腳本使用相對路徑：

```bash
cd src
python extract_attack_descriptions.py
python sbert_build_index.py
```

主要輸出：

```text
src/cti_attack_descriptions.jsonl
src/vector_store_sbert/index.faiss
src/vector_store_sbert/meta.jsonl
src/vector_store_sbert/build_info.json
```

建立索引與查詢時必須使用相同的 SentenceTransformer 模型。

## CTI Pipeline

CTI 流程：

```text
data/cti_article.jsonl
  -> src/cti_extractor.py
  -> src/cti_actions.jsonl
  -> src/cti_actions_to_candidates.py
  -> src/cti_action_candidates.jsonl
  -> src/cti_candidate_set.py
  -> src/cti_candidates_set.jsonl
  -> src/cti_validator.py
  -> src/cti_validate_rank.jsonl
```

執行方式：

```bash
# 可在專案根目錄執行；0 代表處理所有尚未完成的文章
python src/cti_extractor.py --batch 0

# 下列舊腳本使用 src/ 作為工作目錄
cd src
python cti_actions_to_candidates.py
python cti_candidate_set.py
cd ..

python src/cti_validator.py
```

Extractor 與 Validator 會以追加模式保留進度。重新跑實驗前，請先備份或明確處理既有 JSONL，避免新舊結果混在一起。

## Log Pipeline

Log 流程：

```text
Raw Log
  -> Wazuh Bridge
  -> Log Translator / Extractor
  -> action-level candidates
  -> batch-level candidate aggregation
  -> LLM Validator
  -> neighboring-window merge
```

目前 OpenSSH Bridge 使用：

```text
Window size: 50 lines
Stride: 25 lines
Overlap: 50%
```

重疊視窗用來降低攻擊行為剛好落在固定切割邊界的問題。涵蓋率比較請見 `LOG_WINDOW_COVERAGE_COMPARISON.md`。

目前 `src/LOG` 的部分腳本以目前工作目錄尋找檔案，因此建議由該目錄執行：

```bash
cd src/LOG

# 每次將下一個 50-line window 送入 Wazuh
python wazuh_bridge.py

# 處理指定 Batch；不指定時部分腳本使用最新 Batch
python log_extractor.py --batch 1
python log_actions_to_candidates.py --batch 1
python log_candidate_set.py --batch 1
python log_validator.py --batch 1

# 所有 Batch 完成後，合併相鄰三個驗證視窗
python merge_validation_windows.py --span 3
```

主要輸出：

```text
src/LOG/wazuh_analysis_result.json
src/LOG/log_context_action.jsonl
src/LOG/log_action_candidates.jsonl
src/LOG/log_candidates_set.jsonl
src/LOG/log_validate_rank.jsonl
src/LOG/log_validate_merged.jsonl
```

`wazuh_bridge.py` 目前仍包含專案環境的預設來源與 Replay 路徑。若 Repository 位於不同位置，請先調整 `SOURCE_LOG_FILE` 與 `REPLAY_FILE_PATH`。

## CTI 與 Log 比對

基本 Jaccard：

```bash
python src/threat_matcher.py
```

預設讀取：

```text
src/cti_validate_rank.jsonl
src/LOG/log_validate_rank.jsonl
```

並輸出：

```text
src/basic_match_result.json
```

Weighted Jaccard 的現行精選資料需明確指定路徑：

```bash
python src/weighted_threat_matcher.py \
  --cti-path src/cti_validate_rank.jsonl \
  --log-gold-path experiments/abaltion2/log_openssh/gold/log_gold.jsonl \
  --relevance-gold-path experiments/trust_inference_weighted/log_most_relevant_cti_gold.jsonl \
  --attack-path data/cti/enterprise-attack/enterprise-attack.json \
  --out-dir experiments/trust_inference_weighted
```

## 精選實驗成果

精選成果位於 `experiments/abaltion2/summary_metrics.csv`。

| Dataset | Evaluation | Method | Items | Precision | Recall | F1 |
|---|---|---|---:|---:|---:|---:|
| CTI | Parent/Sub relaxed | Full Pipeline | 50 | 0.8321 | 0.7423 | 0.7846 |
| OpenSSH | Exact | Full Pipeline | 10 | 0.7273 | 0.8000 | 0.7619 |
| Windows | Exact | Full Pipeline | 10 | 0.6667 | 0.4675 | 0.5496 |
| Windows Security-only | Exact | Windows Prompt + Lexical v2 | 20 | 0.5676 | 0.8077 | 0.6667 |
| Windows Security-only | Parent-level | Windows Prompt + Lexical v2 | 20 | 0.6111 | 0.8462 | 0.7097 |

各資料集資料夾通常包含：

```text
gold/          評估標籤
prompts/       實驗使用的 Prompt
metrics/       Precision / Recall / F1
predictions/   模型預測
intermediate/  Context / Actions / Candidates
source/        執行設定、來源資料或重現程式
```

## 執行時間實驗

`experiments/avg-cost/` 保存各模組耗時、資料量與測量程式。

| Dataset | 平均完整流程耗時 |
|---|---:|
| CTI | 13.202 秒／篇 |
| OpenSSH | 31.177 秒／Window |
| OpenSSH（50% overlap） | 25.286 秒／Window |
| Web | 25.413 秒／Window |
| Windows | 110.169 秒／Window |


## Weighted trust inference 實驗

`experiments/trust_inference_weighted/` 保存 Baseline Jaccard 與 Weighted Jaccard 排名。

目前 Top-1、Top-3、Top-5 Hit Rate 均為 100%，但兩種方法的排名完全相同。原因是測試集只有 10 筆 OpenSSH Log，且 Gold TTP 組合相同；重疊 Technique 的權重也一致。

因此目前只能說 Weighted 方法在這批資料上沒有降低結果，不能證明它優於 Baseline。詳見 `experiments/trust_inference_weighted/ANALYSIS_SUMMARY.md`。

## 評估指標

```text
TP = Prediction 與 Gold 都包含的 TTP
FP = Prediction 有、Gold 沒有的 TTP
FN = Gold 有、Prediction 沒有的 TTP

Precision = TP / (TP + FP)
Recall    = TP / (TP + FN)
F1        = 2 × Precision × Recall / (Precision + Recall)
```

本專案同時使用：

- Exact：Technique ID 必須完全相同。
- Parent-level：Parent 與 Sub-technique 正規化到 Parent。
- Parent/Sub relaxed：Parent 與其 Sub-technique 可視為相符。

比較結果前必須先確認使用的是哪一種口徑。
