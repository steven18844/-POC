# Unit42 Summary URL Audit Final

核對對象：`src/catch_cti/unit42_cti_article_llm_summary.jsonl`，共 61 筆。

核對方式：逐筆抓取 `url` 對應的 Unit42 網頁，抽取頁面標題與正文文字，和本地 `content` 摘要做主題與關鍵詞核對。

判斷說明：
- `MATCH`：content 的攻擊行為摘要和 URL 原文主題相符。
- `NO_CONCRETE_BEHAVIOR_SUMMARY`：content 表示沒有具體攻擊行為，且 URL 文章性質偏宣導、活動或非攻擊技術報告。
- `LIKELY_MATCH` / `REVIEW`：需要人工抽查。

## Summary

- MATCH: 59
- NO_CONCRETE_BEHAVIOR_SUMMARY: 2

## Results

| Line | Verdict | HTTP | Page Title | URL | Note |
|---:|---|---:|---|---|---|
| 1 | MATCH | 200 | Fooling AI Agents: Web-Based Indirect Prompt Injection Observed in the Wild | https://unit42.paloaltonetworks.com/ai-agent-prompt-injection/ | content 的攻擊行為關鍵詞與 URL 原文高度重疊，判定為同一主題。 |
| 2 | MATCH | 200 | Fracturing Software Security With Frontier AI Models | https://unit42.paloaltonetworks.com/ai-software-security-risks/ | content 的攻擊行為關鍵詞與 URL 原文高度重疊，判定為同一主題。 |
| 3 | MATCH | 200 | Analyzing the Current State of AI Use in Malware | https://unit42.paloaltonetworks.com/ai-use-in-malware/ | content 的攻擊行為關鍵詞與 URL 原文高度重疊，判定為同一主題。 |
| 4 | MATCH | 200 | When Wi-Fi Encryption Fails: Protecting Your Enterprise from AirSnitch Attacks | https://unit42.paloaltonetworks.com/air-snitch-enterprise-wireless-attacks/ | content 的攻擊行為關鍵詞與 URL 原文高度重疊，判定為同一主題。 |
| 5 | MATCH | 200 | When an Attacker Meets a Group of Agents: Navigating Amazon Bedrock's Multi-Agent Applicat | https://unit42.paloaltonetworks.com/amazon-bedrock-multiagent-applications/ | content 的攻擊行為關鍵詞與 URL 原文高度重疊，判定為同一主題。 |
| 6 | MATCH | 200 | Can AI Attack the Cloud? Lessons From Building an Autonomous Cloud Offensive Multi-Agent S | https://unit42.paloaltonetworks.com/autonomous-ai-cloud-attacks/ | content 的攻擊行為關鍵詞與 URL 原文高度重疊，判定為同一主題。 |
| 7 | MATCH | 200 | Threat Brief: Widespread Impact of the Axios Supply Chain Attack | https://unit42.paloaltonetworks.com/axios-supply-chain-attack/ | content 的攻擊行為關鍵詞與 URL 原文高度重疊，判定為同一主題。 |
| 8 | MATCH | 200 | VShell and SparkRAT Observed in Exploitation of BeyondTrust Critical Vulnerability (CVE-20 | https://unit42.paloaltonetworks.com/beyondtrust-cve-2026-1731/ | content 的攻擊行為關鍵詞與 URL 原文高度重疊，判定為同一主題。 |
| 9 | MATCH | 200 | Boggy Serpens Threat Assessment | https://unit42.paloaltonetworks.com/boggy-serpens-threat-assessment/ | content 的攻擊行為關鍵詞與 URL 原文高度重疊，判定為同一主題。 |
| 10 | MATCH | 200 | Cracks in the Bedrock: Escaping the AWS AgentCore Sandbox | https://unit42.paloaltonetworks.com/bypass-of-aws-sandbox-network-isolation-mode/ | content 的攻擊行為關鍵詞與 URL 原文高度重疊，判定為同一主題。 |
| 11 | MATCH | 200 | Threat Brief: Exploitation of PAN-OS Captive Portal Zero-Day for Unauthenticated Remote Co | https://unit42.paloaltonetworks.com/captive-portal-zero-day/ | content 的攻擊行為關鍵詞與 URL 原文高度重疊，判定為同一主題。 |
| 12 | MATCH | 200 | An Investigation Into Years of Undetected Operations Targeting High-Value Sectors | https://unit42.paloaltonetworks.com/cl-unk-1068-targets-critical-sectors/ | content 的攻擊行為關鍵詞與 URL 原文高度重疊，判定為同一主題。 |
| 13 | NO_CONCRETE_BEHAVIOR_SUMMARY | 200 | Happy 9th Anniversary, CTA: A Celebration of Collaboration in Cyber Defense | https://unit42.paloaltonetworks.com/cta-9th-anniversary/ | 本地 content 表示沒有具體攻擊行為；此類文章多為宣導、活動或非技術攻擊報告，需以文章性質判斷，不適合用攻擊關鍵詞重疊評分。 |
| 14 | MATCH | 200 | Exploitation of Critical Vulnerability in React Server Components (Updated December 12) | https://unit42.paloaltonetworks.com/cve-2025-55182-react-and-cve-2025-66478-next/ | content 的攻擊行為關鍵詞與 URL 原文高度重疊，判定為同一主題。 |
| 15 | MATCH | 200 | Copy Fail: What You Need to Know About the Most Severe Linux Threat in Years | https://unit42.paloaltonetworks.com/cve-2026-31431-copy-fail/ | content 的攻擊行為關鍵詞與 URL 原文高度重疊，判定為同一主題。 |
| 16 | MATCH | 200 | Stay Secure: Why Cyber Hygiene Should Be Part of Your Personal Hygiene | https://unit42.paloaltonetworks.com/cyber-hygiene/ | content 的攻擊行為關鍵詞與 URL 原文高度重疊，判定為同一主題。 |
| 17 | NO_CONCRETE_BEHAVIOR_SUMMARY | 200 | Who Does Cybersecurity Need? You! | https://unit42.paloaltonetworks.com/cybersecurity-is-for-everyone/ | 本地 content 表示沒有具體攻擊行為；此類文章多為宣導、活動或非技術攻擊報告，需以文章性質判斷，不適合用攻擊關鍵詞重疊評分。 |
| 18 | MATCH | 200 | Essential Data Sources for Detection Beyond the Endpoint | https://unit42.paloaltonetworks.com/detection-beyond-the-endpoint/ | content 的攻擊行為關鍵詞與 URL 原文高度重疊，判定為同一主題。 |
| 19 | MATCH | 200 | DNS OverDoS: Are Private Endpoints Too Private? | https://unit42.paloaltonetworks.com/dos-attacks-and-azure-private-endpoint/ | content 的攻擊行為關鍵詞與 URL 原文高度重疊，判定為同一主題。 |
| 20 | MATCH | 200 | Double Agents: Exposing Security Blind Spots in GCP Vertex AI | https://unit42.paloaltonetworks.com/double-agents-vertex-ai/ | content 的攻擊行為關鍵詞與 URL 原文高度重疊，判定為同一主題。 |
| 21 | MATCH | 200 | Suspected China-Based Espionage Operation Against Military Targets in Southeast Asia | https://unit42.paloaltonetworks.com/espionage-campaign-against-military-targets/ | content 的攻擊行為關鍵詞與 URL 原文高度重疊，判定為同一主題。 |
| 22 | MATCH | 200 | Converging Interests: Analysis of Threat Clusters Targeting a Southeast Asian Government | https://unit42.paloaltonetworks.com/espionage-campaigns-target-se-asian-government-org/ | content 的攻擊行為關鍵詞與 URL 原文高度重疊，判定為同一主題。 |
| 23 | MATCH | 200 | Iranian Cyber Threat Evolution: From MBR Wipers to Identity Weaponization | https://unit42.paloaltonetworks.com/evolution-of-iran-cyber-threats/ | content 的攻擊行為關鍵詞與 URL 原文高度重疊，判定為同一主題。 |
| 24 | MATCH | 200 | Cracks in the Bedrock: Agent God Mode | https://unit42.paloaltonetworks.com/exploit-of-aws-agentcore-iam-god-mode/ | content 的攻擊行為關鍵詞與 URL 原文高度重疊，判定為同一主題。 |
| 25 | MATCH | 200 | A Deep Dive Into Attempted Exploitation of CVE-2023-33538 | https://unit42.paloaltonetworks.com/exploitation-of-cve-2023-33538/ | content 的攻擊行為關鍵詞與 URL 原文高度重疊，判定為同一主題。 |
| 26 | MATCH | 200 | Frontier AI and the Future of Defense: Your Top Questions Answered | https://unit42.paloaltonetworks.com/frontier-ai-top-questions-answered/ | content 的攻擊行為關鍵詞與 URL 原文高度重疊，判定為同一主題。 |
| 27 | MATCH | 200 | Auditing the Gatekeepers: Fuzzing "AI Judges" to Bypass Security Controls | https://unit42.paloaltonetworks.com/fuzzing-ai-judges-security-bypass/ | content 的攻擊行為關鍵詞與 URL 原文高度重疊，判定為同一主題。 |
| 28 | MATCH | 200 | Taming Agentic Browsers: Vulnerability in Chrome Allowed Extensions to Hijack New Gemini P | https://unit42.paloaltonetworks.com/gemini-live-in-chrome-hijacking/ | content 的攻擊行為關鍵詞與 URL 原文高度重疊，判定為同一主題。 |
| 29 | MATCH | 200 | Open, Closed and Broken: Prompt Fuzzing Finds LLMs Still Fragile Across Open and Closed Mo | https://unit42.paloaltonetworks.com/genai-llm-prompt-fuzzing/ | content 的攻擊行為關鍵詞與 URL 原文高度重疊，判定為同一主題。 |
| 30 | MATCH | 200 | Insights: Increased Risk of Wiper Attacks | https://unit42.paloaltonetworks.com/handala-hack-wiper-attacks/ | content 的攻擊行為關鍵詞與 URL 原文高度重疊，判定為同一主題。 |
| 31 | MATCH | 200 | That AI Extension Helping You Write Emails? It’s Reading Them First | https://unit42.paloaltonetworks.com/high-risk-gen-ai-browser-extensions/ | content 的攻擊行為關鍵詞與 URL 原文高度重疊，判定為同一主題。 |
| 32 | MATCH | 200 | Privileged File System Vulnerability Present in a SCADA System | https://unit42.paloaltonetworks.com/iconics-suite-cve-2025-0921/ | content 的攻擊行為關鍵詞與 URL 原文高度重疊，判定為同一主題。 |
| 33 | MATCH | 200 | Threat Brief: Escalation of Cyber Risk Related to Iran (Updated April 17) | https://unit42.paloaltonetworks.com/iranian-cyberattacks-2026/ | content 的攻擊行為關鍵詞與 URL 原文高度重疊，判定為同一主題。 |
| 34 | MATCH | 200 | Critical Vulnerabilities in Ivanti EPMM Exploited | https://unit42.paloaltonetworks.com/ivanti-cve-2026-1281-cve-2026-1340/ | content 的攻擊行為關鍵詞與 URL 原文高度重疊，判定為同一主題。 |
| 35 | MATCH | 200 | Microsoft WSUS Remote Code Execution (CVE-2025-59287) Actively Exploited in the Wild (Upda | https://unit42.paloaltonetworks.com/microsoft-cve-2025-59287/ | content 的攻擊行為關鍵詞與 URL 原文高度重疊，判定為同一主題。 |
| 36 | MATCH | 200 | Understanding Current Threats to Kubernetes Environments | https://unit42.paloaltonetworks.com/modern-kubernetes-threats/ | content 的攻擊行為關鍵詞與 URL 原文高度重疊，判定為同一主題。 |
| 37 | MATCH | 200 | Threat Brief: MongoDB Vulnerability (CVE-2025-14847) | https://unit42.paloaltonetworks.com/mongobleed-cve-2025-14847/ | content 的攻擊行為關鍵詞與 URL 原文高度重疊，判定為同一主題。 |
| 38 | MATCH | 200 | The npm Threat Landscape: Attack Surface and Mitigations (Updated May 1) | https://unit42.paloaltonetworks.com/monitoring-npm-supply-chain-attacks/ | content 的攻擊行為關鍵詞與 URL 原文高度重疊，判定為同一主題。 |
| 39 | MATCH | 200 | A Peek Into Muddled Libra’s Operational Playbook | https://unit42.paloaltonetworks.com/muddled-libra-ops-playbook/ | content 的攻擊行為關鍵詞與 URL 原文高度重疊，判定為同一主題。 |
| 40 | MATCH | 200 | Threat Brief: Nation-State Actor Steals F5 Source Code and Undisclosed Vulnerabilities | https://unit42.paloaltonetworks.com/nation-state-threat-actor-steals-f5-source-code/ | content 的攻擊行為關鍵詞與 URL 原文高度重疊，判定為同一主題。 |
| 41 | MATCH | 200 | Navigating Security Tradeoffs of AI Agents | https://unit42.paloaltonetworks.com/navigating-security-tradeoffs-ai-agents/ | content 的攻擊行為關鍵詞與 URL 原文高度重疊，判定為同一主題。 |
| 42 | MATCH | 200 | Nation-State Actors Exploit Notepad++ Supply Chain | https://unit42.paloaltonetworks.com/notepad-infrastructure-compromise/ | content 的攻擊行為關鍵詞與 URL 原文高度重疊，判定為同一主題。 |
| 43 | MATCH | 200 | "Shai-Hulud" Worm Compromises npm Ecosystem in Supply Chain Attack (Updated November 26) | https://unit42.paloaltonetworks.com/npm-supply-chain-attack/ | content 的攻擊行為關鍵詞與 URL 原文高度重疊，判定為同一主題。 |
| 44 | MATCH | 200 | Bring the Fight to the Edge: Turning Time Into an Advantage in OT Security | https://unit42.paloaltonetworks.com/ot-edge-security/ | content 的攻擊行為關鍵詞與 URL 原文高度重疊，判定為同一主題。 |
| 45 | MATCH | 200 | Google Cloud Authenticator: The Hidden Mechanisms of Passwordless Authentication | https://unit42.paloaltonetworks.com/passwordless-authentication/ | content 的攻擊行為關鍵詞與 URL 原文高度重疊，判定為同一主題。 |
| 46 | MATCH | 200 | Threat Brief: Recruiting Scheme Impersonating Palo Alto Networks Talent Acquisition Team | https://unit42.paloaltonetworks.com/phishing-attackers-pose-as-panw-recruiters/ | content 的攻擊行為關鍵詞與 URL 原文高度重疊，判定為同一主題。 |
| 47 | MATCH | 200 | Why Smart People Fall For Phishing Attacks | https://unit42.paloaltonetworks.com/psychology-of-phishing/ | content 的攻擊行為關鍵詞與 URL 原文高度重疊，判定為同一主題。 |
| 48 | MATCH | 200 | Phishing on the Edge of the Web and Mobile Using QR Codes | https://unit42.paloaltonetworks.com/qr-codes-as-attack-vector/ | content 的攻擊行為關鍵詞與 URL 原文高度重疊，判定為同一主題。 |
| 49 | MATCH | 200 | From Linear to Complex: An Upgrade in RansomHouse Encryption | https://unit42.paloaltonetworks.com/ransomhouse-encryption-upgrade/ | content 的攻擊行為關鍵詞與 URL 原文高度重疊，判定為同一主題。 |
| 50 | MATCH | 200 | Remote Code Execution With Modern AI/ML Formats and Libraries | https://unit42.paloaltonetworks.com/rce-vulnerabilities-in-ai-python-libraries/ | content 的攻擊行為關鍵詞與 URL 原文高度重疊，判定為同一主題。 |
| 51 | MATCH | 200 | The Next Frontier of Runtime Assembly Attacks: Leveraging LLMs to Generate Phishing JavaSc | https://unit42.paloaltonetworks.com/real-time-malicious-javascript-through-llms/ | content 的攻擊行為關鍵詞與 URL 原文高度重疊，判定為同一主題。 |
| 52 | MATCH | 200 | Who’s Really Shopping? Retail Fraud in the Age of Agentic AI | https://unit42.paloaltonetworks.com/retail-fraud-agentic-ai/ | content 的攻擊行為關鍵詞與 URL 原文高度重疊，判定為同一主題。 |
| 53 | MATCH | 200 | Understanding the Russian Cyberthreat to the 2026 Winter Olympics | https://unit42.paloaltonetworks.com/russian-cyberthreat-2026-winter-olympics/ | content 的攻擊行為關鍵詞與 URL 原文高度重疊，判定為同一主題。 |
| 54 | MATCH | 200 | Securing Vibe Coding Tools: Scaling Productivity Without Scaling Risk | https://unit42.paloaltonetworks.com/securing-vibe-coding-tools/ | content 的攻擊行為關鍵詞與 URL 原文高度重疊，判定為同一主題。 |
| 55 | MATCH | 200 | The Shadow Campaigns: Uncovering Global Espionage | https://unit42.paloaltonetworks.com/shadow-campaigns-uncovering-global-espionage/ | content 的攻擊行為關鍵詞與 URL 原文高度重疊，判定為同一主題。 |
| 56 | MATCH | 200 | Anatomy of an Attack: The Payroll Pirates and the Power of Social Engineering | https://unit42.paloaltonetworks.com/social-engineering-payroll-pirates/ | content 的攻擊行為關鍵詞與 URL 原文高度重疊，判定為同一主題。 |
| 57 | MATCH | 200 | Weaponizing the Protectors: TeamPCP’s Multi-Stage Supply Chain Attack on Security Infrastr | https://unit42.paloaltonetworks.com/teampcp-supply-chain-attacks/ | content 的攻擊行為關鍵詞與 URL 原文高度重疊，判定為同一主題。 |
| 58 | MATCH | 200 | Threat Brief: Salesloft Drift Integration Used To Compromise Salesforce Instances | https://unit42.paloaltonetworks.com/threat-brief-compromised-salesforce-instances/ | content 的攻擊行為關鍵詞與 URL 原文高度重疊，判定為同一主題。 |
| 59 | MATCH | 200 | Novel Technique to Detect Cloud Threat Actor Operations | https://unit42.paloaltonetworks.com/tracking-threat-groups-through-cloud-logging/ | content 的攻擊行為關鍵詞與 URL 原文高度重疊，判定為同一主題。 |
| 60 | MATCH | 200 | VVS Discord Stealer Using Pyarmor for Obfuscation and Detection Evasion | https://unit42.paloaltonetworks.com/vvs-stealer/ | content 的攻擊行為關鍵詞與 URL 原文高度重疊，判定為同一主題。 |
| 61 | MATCH | 200 | Threat Insights: Active Exploitation of Cisco ASA Zero Days | https://unit42.paloaltonetworks.com/zero-day-vulnerabilities-affect-cisco-software/ | content 的攻擊行為關鍵詞與 URL 原文高度重疊，判定為同一主題。 |
