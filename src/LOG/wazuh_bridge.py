import json
import time
import os
import sys
import requests
from requests.auth import HTTPBasicAuth
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# --- 設定區 ---
WAZUH_API_URL = os.getenv(
    "WAZUH_API_URL",
    "https://127.0.0.1:9200/wazuh-alerts-*/_search",
)
WAZUH_USER = os.getenv("WAZUH_USER", "admin")
WAZUH_PASS = os.getenv("WAZUH_PASS", "")

SOURCE_LOG_FILE = "/home/test/cti-ttp-pipeline/data/OpenSSH_2k.log" 
REPLAY_FILE_PATH = "/home/test/cti-ttp-pipeline/data/replay_ssh.log" 
OUTPUT_JSON_PATH = "wazuh_analysis_result.json" 
STATE_FILE = "bridge_state.json"

BATCH_SIZE = 50
# 50 行視窗、每次往後 25 行：
# base:   1-50, 51-100, 101-150 ...
# offset: 26-75, 76-125, 126-175 ...
STRIDE_SIZE = 25
WAIT_TIME = 15  
FETCH_SIZE = 200 

class WazuhLogBridge:
    def __init__(self):
        print(f"🚀 CTI Bridge (Clean JSON Mode) 啟動中...")

    def write_logs(self, log_lines):
        if not os.path.exists(REPLAY_FILE_PATH):
             open(REPLAY_FILE_PATH, 'w').close()
             os.chmod(REPLAY_FILE_PATH, 0o666)
             
        with open(REPLAY_FILE_PATH, "a") as f:
            for line in log_lines:
                f.write(line)
        print(f"📥 已寫入 {len(log_lines)} 行 Logs，等待 Wazuh 處理...")

    def fetch_and_filter_alerts(self, current_log_batch):
        print(f"⏳ 等待 {WAIT_TIME} 秒讓索引建立...", end="", flush=True)
        time.sleep(WAIT_TIME)
        print(" 查詢中！")

        detected_ttps = []
        
        query_payload = {
            "size": FETCH_SIZE,
            "sort": [{"@timestamp": {"order": "desc"}}],
            "_source": ["rule", "full_log", "timestamp"]
        }

        try:
            response = requests.get(
                WAZUH_API_URL,
                auth=HTTPBasicAuth(WAZUH_USER, WAZUH_PASS),
                json=query_payload,
                verify=False,
                timeout=10
            )
            
            if response.status_code != 200:
                print(f"❌ API 查詢失敗: {response.status_code}")
                return []
            
            data = response.json()
            hits = data.get("hits", {}).get("hits", [])
            
            # Anchor Matching
            for hit in hits:
                source = hit.get("_source", {})
                rule = source.get("rule", {})
                mitre = rule.get("mitre", {})
                alert_full_log = source.get("full_log", "").strip()

                if "id" in mitre:
                    is_match = False
                    for batch_line in current_log_batch:
                        if alert_full_log in batch_line or batch_line.strip() in alert_full_log:
                            is_match = True
                            break
                    
                    if is_match:
                        extracted_data = {
                            "ttp_id": mitre.get("id", []),
                            "ttp_name": mitre.get("technique", []),
                            "description": rule.get("description", "N/A")
                            # 【修改】這裡不加 is_inferred，保持 JSON 乾淨
                        }
                        
                        data_str = json.dumps(extracted_data, sort_keys=True)
                        existing_strs = [json.dumps(x, sort_keys=True) for x in detected_ttps]
                        
                        if data_str not in existing_strs:
                            detected_ttps.append(extracted_data)

        except Exception as e:
            print(f"❌ 發生錯誤: {e}")

        return detected_ttps

    def save_to_json(self, batch_id, log_batch, wazuh_results, start_line, end_line, window_group):
        record = {
            "batch_id": batch_id,
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "start_line": start_line,
            "end_line": end_line,
            "window_group": window_group,
            "window_size": BATCH_SIZE,
            "stride_size": STRIDE_SIZE,
            "input_logs": [line.strip() for line in log_batch],
            "wazuh_analysis": wazuh_results
        }
        
        data = []
        if os.path.exists(OUTPUT_JSON_PATH):
            with open(OUTPUT_JSON_PATH, "r", encoding='utf-8') as f:
                try:
                    data = json.load(f)
                except json.JSONDecodeError:
                    pass
        
        data.append(record)
        
        with open(OUTPUT_JSON_PATH, "w", encoding='utf-8') as f:
            json.dump(data, f, indent=4, ensure_ascii=False)
        print(f"💾 結果已追加至 {OUTPUT_JSON_PATH}")

# --- 進度與狀態管理 ---
def load_state():
    if os.path.exists(STATE_FILE):
        with open(STATE_FILE, "r") as f:
            try:
                state = json.load(f)
                return state.get("next_start_line", state.get("next_line", 0)), state.get("last_valid_analysis", [])
            except:
                pass
    return 0, []

def save_state(next_start_line, analysis_result):
    with open(STATE_FILE, "w") as f:
        json.dump({
            "next_start_line": next_start_line,
            "next_line": next_start_line,
            "last_valid_analysis": analysis_result
        }, f)

# --- 主程式 ---
def main():
    bridge = WazuhLogBridge()
    
    if not os.path.exists(SOURCE_LOG_FILE):
        print(f"❌ 找不到原始 Log 檔")
        return

    with open(SOURCE_LOG_FILE, "r") as f:
        all_lines = f.readlines()
    
    start_line, last_valid_analysis = load_state()
    end_line = min(start_line + BATCH_SIZE, len(all_lines))

    batch_id = (start_line // STRIDE_SIZE) + 1
    window_group = "base" if start_line % BATCH_SIZE == 0 else "offset"
    total_lines = len(all_lines)
    
    if start_line >= total_lines:
        print(f"🎉 所有 Log 已處理完畢。")
        sys.exit(0)

    current_batch = all_lines[start_line : end_line]
    
    print(f"\n{'='*10} 第 {batch_id} 批次 {'='*10}")
    print(f"📄 視窗類型: {window_group}")
    print(f"📄 處理行數: {start_line + 1} ~ {end_line}")
    
    # 執行流程
    bridge.write_logs(current_batch)
    current_results = bridge.fetch_and_filter_alerts(current_batch)
    
    # --- 判斷與顯示邏輯 (只影響終端機顯示) ---
    final_results = []
    
    if len(current_results) > 0:
        # 情況 A: Wazuh 有抓到
        print(f"✅ [Wazuh響應] 成功捕獲 {len(current_results)} 筆 TTP")
        final_results = current_results
        for item in final_results:
            print(f"   - {item['ttp_id']} : {item['description']}")
            
    else:
        # 情況 B: Wazuh 靜音 (繼承)
        print(f"⚠️ [Wazuh靜音] 未產生新警報...")
        if len(last_valid_analysis) > 0:
            print(f"🔄 [繼承] 此批繼承自上一輪結果 ({len(last_valid_analysis)} 筆)")
            final_results = last_valid_analysis
            for item in final_results:
                # 這裡只印出來給你看，不會改到 final_results 的內容
                print(f"   - (繼承) {item['ttp_id']} : {item['description']}")
        else:
            print(f"❌ [繼承失敗] 上一輪也是空的，本輪結果為空。")
            final_results = []

    # 存檔 (存的是乾淨的 final_results)
    bridge.save_to_json(
        batch_id=batch_id,
        log_batch=current_batch,
        wazuh_results=final_results,
        start_line=start_line + 1,
        end_line=end_line,
        window_group=window_group,
    )
    
    # 更新狀態
    save_state(start_line + STRIDE_SIZE, final_results)
    
    print(f"✨ 任務完成！")

if __name__ == "__main__":
    main()
