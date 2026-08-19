#!/usr/bin/env python3
"""Run a Windows LOG ablation preview on structured Windows attack logs.

The repo does not currently contain a Windows LOG gold file. This script builds
a deterministic, traceable preview gold from `windows_attack_2k_structured_compact.log`
using EventID/Action/CommandLine mappings, then runs the existing split LOG
pipeline with Windows-focused prompts.
"""

import argparse
import json
import re
import time
from collections import Counter, defaultdict
from pathlib import Path

import run_full_pipeline_model_comparison as base
import run_log_split_translator_extractor as runner


ROOT = Path(__file__).resolve().parents[3]
PREVIEW_DIR = ROOT / "experiments/ablation/windows_log_preview"
WINDOWS_LOG = ROOT / "data/windows_attack_2k_structured_compact.log"
WINDOWS_WAZUH = PREVIEW_DIR / "windows_wazuh_preview.json"
WINDOWS_GOLD = PREVIEW_DIR / "windows_log_gold_preview.jsonl"
ORIGINAL_CALL_JSON = base.call_json


def extract_json_repair_concat(text: str) -> dict:
    try:
        return base.extract_json(text)
    except Exception:
        stripped = (text or "").strip()
        stripped = re.sub(r"^```(?:json)?\s*|\s*```$", "", stripped, flags=re.I | re.S).strip()
        match = re.search(r"\{.*\}", stripped, flags=re.S)
        obj_text = match.group(0) if match else stripped
        obj_text = re.sub(r'"\s*\+\s*(?:\r?\n\s*)"', "", obj_text)
        obj_text = re.sub(r'\\(?!["\\/bfnrtu])', r"\\\\", obj_text)
        return json.loads(obj_text, strict=False)


def call_json_repair_concat(model: str, prompt: str, num_predict: int = 1024) -> dict:
    if model.startswith("openai:"):
        return ORIGINAL_CALL_JSON(model, prompt, num_predict=num_predict)
    last_error = None
    for attempt in range(base.RETRIES + 1):
        try:
            return extract_json_repair_concat(base.call_llm(model, prompt, num_predict=num_predict))
        except Exception as exc:
            last_error = exc
            if attempt < base.RETRIES:
                time.sleep(1)
    raise RuntimeError(f"{model} JSON call failed: {last_error}")


WINDOWS_TRANSLATOR_PROMPT = """You are a Windows security log translator.
Convert raw Windows Event logs into short factual evidence lines for ATT&CK mapping.

Rules:
1. Return ONLY valid JSON. Do not output markdown, comments, labels, or text before/after JSON.
2. The value of "context" must be one string containing newline-separated evidence lines.
3. Each evidence line must be short and start with EventID when present.
4. Preserve fields needed for ATT&CK mapping: EventID, host, account, source IP, logon type, process, parent process, command line, service/task/log name, and outcome.
5. Keep suspicious Windows evidence: repeated 4625 failures, 4624 LogonType 10, 4688 powershell/cmd/certutil/bitsadmin/wmic/rundll32/regsvr32/vssadmin/schtasks/wevtutil, 4698 task creation, 7045 service install, 1102 audit log clearing, 4720 user creation, 4732 local group change, and Defender changes.
6. To keep JSON valid, replace Windows path backslashes with forward slashes in output, for example C:/Windows/System32/cmd.exe. Keep the command tokens and arguments.
7. Do not infer compromise, malware, or MITRE IDs.

Output a single JSON object with exactly this schema:
{{"context":"EventID 4688 host=... account=... process=... command_line=... outcome=...\\nEventID 4625 host=... account=... source_ip=... logon_type=... outcome=..."}}

### DETECTION HINTS
{hints}

### RAW LOGS
{logs}
"""


WINDOWS_ACTION_EXTRACTOR_PROMPT = """You are a Windows log behavior extractor.
Extract short, single-behavior actions from translated Windows security evidence.

Rules:
1. Return ONLY valid JSON. Do not output markdown, comments, or MITRE IDs.
2. Each action must describe one observable behavior that can support ATT&CK mapping.
3. Use short action sentences with one tool/technique per sentence.
4. Preserve EventID, host, account, source IP, logon type, process, parent process, command line, service, task, and outcome.
5. To keep JSON valid, replace Windows path backslashes with forward slashes in output, for example C:/Windows/System32/cmd.exe.
6. Extract repeated failed logons only when multiple failures from the same source or across accounts are visible.
7. Extract successful remote logon only when Logon Type 10 is visible.
8. Extract encoded PowerShell, cmd discovery, certutil download, bitsadmin transfer, rundll32/regsvr32 proxy execution, vssadmin shadow deletion, wevtutil/security log clearing, schtasks task creation, service installation, account creation, group membership change, and Defender configuration change when explicit.
9. Do not extract benign notepad, conhost, svchost, taskhostw, Windows Update, application crash, logoff, or Group Policy success.
10. Do not infer valid accounts, credential dumping, lateral movement, persistence, or impact unless explicit log evidence supports it.

Output a single JSON object with exactly this schema:
{{"actions": ["...", "..."]}}

Log evidence:
<<<{context}>>>
"""


WINDOWS_RAW_ACTION_EXTRACTOR_PROMPT = """You are a Windows log behavior extractor.
Extract short, single-behavior actions directly from raw Windows Event logs.

Rules:
1. Return ONLY valid JSON. Do not output markdown, comments, or MITRE IDs.
2. Each action must describe one observable behavior with one tool/technique per sentence.
3. Preserve EventID, host, account, source IP, logon type, process, parent process, command line, service, task, and outcome.
4. To keep JSON valid, replace Windows path backslashes with forward slashes in output, for example C:/Windows/System32/cmd.exe. Keep suspicious command tokens and arguments.
5. Consolidate repeated equivalent failed logons, but keep distinct sources/accounts when relevant.
6. Do not extract benign noise, application crashes, Windows Update, logoff, or normal service/process starts.

Output a single JSON object with exactly this schema:
{{"actions": ["...", "..."]}}

### DETECTION HINTS
{hints}

### RAW LOGS
{logs}
"""


WINDOWS_VALIDATOR_PROMPT = """You are a Windows security forensic evidence auditor.

Task:
Analyze the provided "Log Narrative" or "Log Evidence" and the "Candidate List" of MITRE ATT&CK techniques.
Select only techniques supported by concrete Windows log evidence.

Decision rules:
1. Failed logons support brute force only when repeated failures or a multi-account/source pattern is visible.
2. Successful Logon Type 10 supports Remote Services / RDP-style remote logon evidence; failed logons alone do not prove valid accounts.
3. Encoded PowerShell, cmd discovery commands, certutil, bitsadmin, rundll32, regsvr32, vssadmin, schtasks, wevtutil, service install, user/group changes, and Defender changes require explicit EventID/process/command evidence.
4. Do not keep broad discovery, persistence, execution, defense evasion, credential access, exfiltration, or impact techniques without exact supporting log facts.
5. Do not map benign process creation, application errors, Windows Update, logoff, Group Policy success, or ordinary SYSTEM process starts.
6. Reasons must cite concrete EventID, process/command, account, source IP, logon type, task/service/log name, or outcome.
7. Prefer these Windows-specific mappings when the candidate is present:
   - encoded PowerShell or powershell.exe EncodedCommand -> T1059.001, not T1027.010.
   - cmd.exe with whoami/ipconfig/net user -> T1059.003 plus the specific discovery candidates if present.
   - LogonType 10 remote interactive logon -> T1021.001 and T1078 when supported; do not choose T1021.006 or T1021.002 unless WinRM or SMB is explicit.
   - vssadmin delete shadows -> T1490.
   - wevtutil cl Security or EventID 1102 -> T1070.001.
   - schtasks /Create or EventID 4698 -> T1053.005.
   - EventID 7045 service installation -> T1543.003, not T1569.002 or T1007.
   - regsvr32 proxy execution -> T1218.010; rundll32 proxy execution -> T1218.011.
   - EventID 4720 user creation -> T1136.001.
   - EventID 4732 local administrators/group membership change -> T1098.
   - bitsadmin transfer -> T1197; certutil download -> T1105.
   - Defender disabled or weakened -> T1562.001.

Output Format (Strict JSON):
Return a JSON object with a single key "final_ttp_list".
The list should contain objects with "technique_id" and "reason", ordered from highest confidence to lowest.

DO NOT output any text outside the JSON object.
"""


ACTION_TO_TTP = {
    "Suspicious process execution - encoded PowerShell": {"T1059.001"},
    "Shadow copies deleted via vssadmin": {"T1490"},
    "Security event log cleared via wevtutil": {"T1070.001"},
    "Audit log cleared": {"T1070.001"},
    "Scheduled task created via schtasks": {"T1053.005"},
    "Scheduled task created": {"T1053.005"},
    "Windows service installed": {"T1543.003"},
    "Proxy execution via rundll32": {"T1218.011"},
    "Proxy execution via regsvr32": {"T1218.010"},
    "Windows Defender configuration changed": {"T1562.001"},
    "User account created": {"T1136.001"},
    "User added to local group": {"T1098"},
    "File transfer via bitsadmin": {"T1197"},
    "File download via certutil": {"T1105"},
}


def extract_field(line: str, name: str) -> str:
    m = re.search(rf'{re.escape(name)}="([^"]*)"', line)
    if m:
        return m.group(1)
    m = re.search(rf'{re.escape(name)}=([^ ]+)', line)
    return m.group(1) if m else ""


def is_security_relevant_line(line: str) -> bool:
    action = extract_field(line, "Action")
    if action and action != "Benign noise":
        benign_actions = {
            "Process created",
            "Special privileges assigned to new logon",
            "Successful logon",
        }
        if action not in benign_actions:
            return True
    event_id = extract_field(line, "EventID")
    if event_id in {"4625", "1102", "4698", "4720", "4732", "7045"}:
        return True
    if action == "Successful logon" and extract_field(line, "LogonType") == "10":
        return True
    if action == "Process created":
        text = line.lower()
        suspicious_tokens = (
            "powershell",
            "encodedcommand",
            "cmd.exe /c",
            "whoami",
            "ipconfig",
            "net user",
            "certutil",
            "bitsadmin",
            "wmic",
            "rundll32",
            "regsvr32",
            "vssadmin",
            "schtasks",
            "wevtutil",
            "set-mppreference",
        )
        return any(token in text for token in suspicious_tokens)
    return False


def gold_for_lines(lines: list[str]) -> set[str]:
    ttps = set()
    failed_by_src = Counter()
    failed_accounts_by_src = defaultdict(set)
    for line in lines:
        action = extract_field(line, "Action")
        ttps.update(ACTION_TO_TTP.get(action, set()))
        if action == "Process created":
            cmd = extract_field(line, "CommandLine").lower()
            proc = extract_field(line, "Process").lower()
            if "whoami" in cmd or "ipconfig" in cmd or "net user" in cmd:
                ttps.update({"T1059.003", "T1033", "T1016", "T1087"})
            if "powershell" in cmd or "powershell.exe" in proc:
                ttps.add("T1059.001")
        if action == "Failed logon":
            src = extract_field(line, "SourceIP") or extract_field(line, "RelatedSourceIP")
            acct = extract_field(line, "Account")
            failed_by_src[src] += 1
            if acct:
                failed_accounts_by_src[src].add(acct)
        if action == "Successful logon":
            if extract_field(line, "LogonType") == "10":
                ttps.update({"T1021.001", "T1078"})
    for src, count in failed_by_src.items():
        if src and src != "N/A" and (count >= 3 or len(failed_accounts_by_src[src]) >= 2):
            ttps.add("T1110")
    return ttps


def build_preview_inputs(batch_size: int, num_batches: int) -> None:
    PREVIEW_DIR.mkdir(parents=True, exist_ok=True)
    lines = [line for line in WINDOWS_LOG.read_text(encoding="utf-8", errors="ignore").splitlines() if line.strip()]
    batches = []
    gold_rows = []
    for idx in range(num_batches):
        start = idx * batch_size
        chunk = lines[start : start + batch_size]
        if not chunk:
            break
        pipeline_logs = [line for line in chunk if is_security_relevant_line(line)]
        batch_id = idx + 1
        action_counts = Counter(extract_field(line, "Action") for line in chunk)
        hints = [{"description": f"{name}: {count} events"} for name, count in action_counts.items() if name and name != "Benign noise"]
        batches.append(
            {
                "batch_id": batch_id,
                "timestamp": "2026-05-27",
                "start_line": start + 1,
                "end_line": start + len(chunk),
                "window_group": f"windows_preview_{batch_id}",
                "input_logs": pipeline_logs,
                "raw_line_count": len(chunk),
                "pipeline_line_count": len(pipeline_logs),
                "wazuh_analysis": hints,
            }
        )
        gold_rows.append(
            {
                "id": batch_id,
                "gold_ttps": sorted(gold_for_lines(chunk)),
                "note": "Deterministic preview gold from structured Windows Action/EventID/CommandLine mapping; requires human review.",
            }
        )
    WINDOWS_WAZUH.write_text(json.dumps(batches, ensure_ascii=False, indent=2), encoding="utf-8")
    with WINDOWS_GOLD.open("w", encoding="utf-8") as f:
        for row in gold_rows:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Windows LOG ablation preview.")
    parser.add_argument("--model", default="llama3.1:8b")
    parser.add_argument("--run-tag", default="windows_log_preview")
    parser.add_argument("--batch-size", type=int, default=50)
    parser.add_argument("--num-batches", type=int, default=10)
    args = parser.parse_args()

    build_preview_inputs(args.batch_size, args.num_batches)

    runner.LOG_WAZUH = WINDOWS_WAZUH
    runner.LOG_GOLD = WINDOWS_GOLD
    runner.LOG_TRANSLATOR_PROMPT = WINDOWS_TRANSLATOR_PROMPT
    runner.LOG_ACTION_EXTRACTOR_PROMPT = WINDOWS_ACTION_EXTRACTOR_PROMPT
    runner.LOG_RAW_ACTION_EXTRACTOR_PROMPT = WINDOWS_RAW_ACTION_EXTRACTOR_PROMPT
    runner.LOG_GENERAL_VALIDATOR_PROMPT = WINDOWS_VALIDATOR_PROMPT
    base.call_json = call_json_repair_concat
    runner.call_json = call_json_repair_concat

    metrics_path = runner.run_log_split(args.model, args.run_tag)
    print(f"[OK] wrote {metrics_path}", flush=True)


if __name__ == "__main__":
    main()
