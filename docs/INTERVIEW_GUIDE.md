# AegisSOC: Interview Guide for a 2026 Fresher (SOC Analyst L1)

## 1. What SOC hiring teams look for in a fresher (2026)

From 2026 SOC hiring guides (GUVI, Scaler, CyberDefenders, Abnormal AI, WinInLife), the same list repeats:

1. **Log analysis**: reading Linux, Windows and web logs and spotting what's abnormal.
2. **SIEM exposure**: Splunk, Wazuh, Sentinel or QRadar. They want to see that you know how a SIEM *thinks*.
3. **Windows Event IDs and Sysmon**: 4624, 4625, 4688, 4720, 4732, 4698, 1102, Sysmon 1/3/10.
4. **Networking basics**: TCP/IP, ports, DNS, HTTP status codes, common attacks.
5. **MITRE ATT&CK**: mapping an alert to a tactic and technique.
6. **Incident response lifecycle**: NIST 800-61 (Prepare, Detect & Analyze, Contain/Eradicate/Recover, Lessons learned).
7. **Scripting**: Python or PowerShell for automation.
8. **Communication**: writing a clear ticket or incident report.
9. **New in 2026: cloud and AI literacy**. Guides now describe these as moving from "nice to have" to *required*.

Typical fresher employers in India are MSSPs and consulting SOCs (IT services majors, Big-4 risk practices, managed security providers). In the interview they test fundamentals plus **one project you can defend in depth**.

## 2. Project options I compared

| # | Project | Stack | How common on GitHub/LinkedIn | Verdict |
|---|---|---|---|---|
| 1 | Wazuh home lab | Wazuh, Sysmon, VirtualBox | **Extremely common** | Good to learn, doesn't stand out |
| 2 | Splunk dashboard project | Splunk Free, SPL | Very common | Same |
| 3 | ELK SIEM on cloud | Elasticsearch, Kibana, Beats | Common | Mostly infra work |
| 4 | Azure Sentinel honeypot (RDP map) | Sentinel, KQL | Very common (tutorial-driven) | Recognised as a copied tutorial |
| 5 | Phishing email analyzer | Python, VirusTotal API | Common | Too narrow |
| 6 | Network IDS with Suricata/Zeek | Suricata, Zeek | Moderate | Network-only |
| 7 | ML intrusion detection on NSL-KDD | scikit-learn | Very common, dataset is dated | Weak for SOC roles |
| 8 | SOAR with Shuffle/TheHive | Shuffle, TheHive, Cortex | Moderate | Good, but needs heavy infra |
| 9 | Detection-as-code repo | Sigma, CI | Rare for freshers | Strong but abstract |
| 10 | **AegisSOC: hybrid human + AI-agent SOC** | Python, Sigma, ATT&CK + ATLAS, UEBA, SOAR, Flask, SQLite | **Rare.** Elastic and Splunk only shipped AI-agent detection content in 2026 | **Picked** |

**Why #10:** it combines 1, 2, 8 and 9 in one codebase you wrote yourself, and adds an AI-agent threat layer few freshers can talk about. Honest caveat: nobody can guarantee that *no one* has built anything similar. What I can tell you is that the usual fresher portfolio (projects 1–7) is very different.

## 3. Your 2-minute pitch (memorize the flow, not the words)

> "I built AegisSOC, a mini SIEM and SOAR in Python, to understand what happens inside tools like Splunk and Wazuh instead of only installing them.
> It ingests four log sources: Linux SSH, Windows Security and Sysmon, web access logs, and telemetry from an AI agent that uses MCP tools. Each source is normalized into one schema.
> Detection has three layers. First, 21 Sigma rules mapped to MITRE ATT&CK and ATLAS. Second, stateful correlation, such as brute force followed by a successful login. Third, UEBA baselines, such as an unusual login hour or an AI agent calling a tool it has never used before.
> Alerts are enriched with threat intel, risk-scored using asset criticality, and grouped into cases, so one attack becomes one incident instead of 30 alerts. SOAR playbooks then contain it.
> To test it, I simulated a full attack chain: web recon, SSH brute force, lateral movement with encoded PowerShell, LSASS dumping, log clearing. It ends with the attacker hijacking our helpdesk AI through a prompt injection hidden in a support ticket. The platform caught every stage, grouped 55 raw hits into one P1 incident, and generated the incident report automatically."

## 4. Walk-through questions you WILL get, with answers

**Q: Walk me through what happens to one log line.**
A: Parser (regex/JSON) → `Event` object with normalized fields → Sigma engine checks every rule whose logsource matches → hits are throttled → correlation and UEBA look across many events → intel enrichment → risk score → case grouping → SOAR → report.

**Q: Why normalize logs?**
A: A brute force has the same meaning whether it's Linux `sshd` or Windows 4625. With `src_ip`, `user` and `action` in common fields, a single correlation rule covers both. That's what Splunk CIM, Elastic ECS and Sentinel ASIM do.

**Q: What is Sigma? Why use it instead of writing SPL?**
A: A vendor-neutral YAML format for detection rules. You write a rule once and convert it to Splunk, Elastic or Sentinel with `sigma-cli`. Companies change SIEMs, so their detections need to be portable.

**Q: Explain your brute-force rule. How did you pick the threshold?**
A: 10 failures from one IP inside a 5-minute sliding window (a deque). Humans mistype 1–3 times, so 10 is far outside normal. It's tunable, and you'd tune it against your own baseline. The more important rule is C-002, **brute force followed by success**, because that means the account was actually compromised.

**Q: Brute force vs password spray?**
A: Brute force is many passwords against one user, so it trips account lockout. Spraying is one password against many users, which evades lockout. C-005 counts *distinct usernames* per IP to catch it.

**Q: Which Windows Event IDs did you use and why?**
A: 4624/4625 (logon success/fail), 4688 or Sysmon 1 (process creation with command line), 4720 (user created), 4732 (added to local group), 4698 (scheduled task), 1102 (log cleared), Sysmon 3 (network connection), Sysmon 10 (process access, used for LSASS).

**Q: Why is LSASS access suspicious? How do you avoid false positives?**
A: LSASS holds credential material in memory, and Mimikatz reads it with access masks like 0x1010. Defender (MsMpEng.exe) also touches LSASS, so the rule has a `filter_system`. The baseline data includes Defender's access, and a test proves it doesn't alert.

**Q: What is encoded PowerShell and why do attackers use it?**
A: `-enc` takes Base64 UTF-16LE. It hides the real command from casual inspection and avoids quoting problems. I'd decode it during triage. Mitigations are Script Block Logging (4104) and Constrained Language Mode.

**Q: What is a LOLBin?**
A: A "living off the land" binary: a signed Windows tool abused by attackers, such as certutil, mshta or rundll32. Allow-listing trusts them, so detection depends on the *command line*.

**Q: Explain UEBA in your project.**
A: It learns 7 days of normal behaviour, then flags deviations on the 8th day. Login hour uses circular statistics, because 23:00 and 01:00 are 2 hours apart, not 22. It also flags first-seen IPs per user, tools an AI agent has never called, and parent→child process pairs never seen on a host. UEBA catches valid-account abuse that signature rules miss.

**Q: What is prompt injection? Direct vs indirect?**
A: An attacker supplies text that the LLM treats as instructions. *Direct*: the user types "ignore your rules" (ATLAS AML.T0051.000 / jailbreak AML.T0054). *Indirect*: the instructions are hidden inside content the agent *reads*, like a ticket, email, web page or RAG document (AML.T0051.001). The attacker never talks to the agent. The innocent user triggers it.

**Q: How do you detect an AI agent hijack when content filters miss it?**
A: Watch what the agent *does*, not what it says, the way you'd watch an insider. Three signals: (1) injection markers in ingested content, (2) **tool-call divergence**, meaning the helpdesk bot has only ever used get_ticket, search_kb and reply_ticket and suddenly calls read_file and http_post, and (3) a kill-chain correlation (C-003): untrusted content → sensitive file → egress to a non-allow-listed domain, all in the same session.

**Q: What would you recommend after the AI incident?**
A: Rotate the AWS keys immediately. Apply least-privilege tool scopes per agent (a helpdesk bot doesn't need file reads). Require human approval for egress tools. Use an egress domain allow-list. Treat all retrieved content as untrusted. Log every tool call, because without that telemetry this attack would be invisible.

**Q: How does risk scoring work? Why not just severity?**
A: Severity alone produces alert fatigue. My score is severity + 15 if the IOC is in a threat feed + asset criticality (a DC or AI gateway counts more than an HR laptop) + 10 if UEBA also flagged the same entity. Example: the internal Nessus scan fires a "high" SQLi rule but stays P2 with no auto-block, because the source is internal and not in any feed.

**Q: How do you group alerts into incidents?**
A: Union-find over shared entities: source IP, user, agent session. Brute-force alerts share an IP with the web recon. The Windows alerts share the user `devops`. The AI alerts share the attacker IP that submitted the poisoned ticket. Everything ends up in one case with one timeline. I deliberately don't link on `agent_id`, because one agent serves many users and that would merge unrelated incidents.

**Q: True positive, false positive, benign true positive?**
A: TP: a real attack, correctly alerted. FP: the alert fired but there's no malicious activity (bad logic). *Benign TP*: the rule worked correctly, but the activity is authorized. The Nessus scan and alice working late are examples. You close them as benign and tune with an allow-list.

**Q: What does SOAR do here? Isn't auto-blocking dangerous?**
A: The playbooks block external IPs, lock compromised accounts, isolate the host that had LSASS dumped, and kill-switch the agent. It's dry-run by default and fully audit-logged. The playbooks require `external_src_ip`, so an internal scanner is never auto-blocked (there's a test for this). In production, you'd auto-contain only high-confidence P1s and send the rest to a human.

**Q: Walk me through the NIST IR lifecycle using your incident.**
A: Detect & Analyze: the alerts and case timeline. Contain: block IP, isolate WS-FIN-07, quarantine the agent. Eradicate: remove the `svc_backup` account and the scheduled task, rotate credentials. Recover: reimage the host, restore the agent with reduced scopes. Lessons learned: MFA on the bastion, key-only SSH, and an egress allow-list for agents.

**Q: What are the limitations?**
A: The data is simulated. It's batch processing, not streaming (there's a `tail -f` helper for that). The Sigma support is a subset. SQLite won't scale. Keyword-based injection detection can be evaded by paraphrasing, which is exactly why the behavioural layers exist. Next steps: Kafka/streaming, an Elastic backend, real Sysmon from a VM, and Atomic Red Team validation.

**Q: How would you investigate CASE-0001 as an L1 analyst?**
A: Check the earliest event (01:40 sqlmap) and confirm with threat intel. Pivot on 203.0.113.66 in Threat Hunt. Confirm the successful SSH login and the commands run afterwards. Pivot on user `devops` to Windows. Decode the PowerShell. Check whether LSASS was dumped (credential exposure). Find the persistence. Notice the log clear, which means there may be missing evidence. Check whether the AI agent exfiltrated anything. Escalate to L2 as a P1, attaching the report.

## 5. Quick fundamentals checklist (expect these too)
- CIA triad; IOC vs IOA; vulnerability vs threat vs risk
- TCP 3-way handshake; ports 22, 53, 80, 443, 445, 3389; HTTP 200/301/403/404/500
- OWASP Top 10 (SQLi, XSS, broken access control) and OWASP **LLM** Top 10 (LLM01 prompt injection)
- Phishing analysis: headers, SPF/DKIM/DMARC, URL defanging
- Hashing vs encryption vs encoding (Base64 is *not* encryption)
- What a SIEM, EDR, XDR, SOAR, IDS/IPS and firewall each do
- Cyber Kill Chain vs MITRE ATT&CK

## 6. Resume bullets (copy and adapt)

**AegisSOC: Hybrid Human + AI-Agent Security Operations Platform** | Python, Sigma, MITRE ATT&CK/ATLAS, Flask, SQLite
- Built an end-to-end SIEM/SOAR pipeline that normalizes 4 log sources (Linux SSH, Windows Security/Sysmon, web, AI-agent MCP telemetry) into a common schema, and detects threats with 21 custom Sigma rules mapped to MITRE ATT&CK and ATLAS.
- Engineered stateful correlation (brute-force→compromise, password spray, multi-tactic campaigns) and UEBA baselines (circular z-score login hours, first-seen IPs, AI tool-call divergence), reducing 55 raw hits to 1 consolidated P1 incident.
- Designed detections for indirect prompt-injection attacks on AI agents, catching a simulated credential-exfiltration kill chain (AML.T0051.001 → T1552.001 → T1567) that keyword filters alone miss.
- Automated containment with YAML SOAR playbooks (IP block, account lock, host isolation, AI-agent kill-switch) with audit logging, plus auto-generated incident reports and ATT&CK Navigator layers. Validated with a 29-test pytest suite.

## 7. Plan for the days before your interview

| Day | Do this |
|---|---|
| 1 | Run it. Read `parsers.py`, `schema.py` and `sigma.py`. Change one Sigma rule and watch the result change. |
| 2 | Read `correlate.py`, `ueba.py` and `store.py`. Explain union-find and circular stats out loud. |
| 3 | Read `soar.py` and `report.py`. Open CASE-0001.md and practise the L1 investigation answer. |
| 4 | Push to GitHub with the screenshots. Pin it. Post on LinkedIn (problem → what you built → one screenshot → what you learned). |
| 5 | Practise the pitch and section 4 answers aloud, recording yourself. |
| Stretch | Ubuntu + Windows VMs: run hydra/sqlmap/Atomic Red Team, feed the real logs in, and convert a rule with `sigma-cli` to Splunk SPL. |

**Golden rule:** be ready to explain every file. If asked "did you use AI to help?", be honest: "Yes, as an assistant, the way engineers do now. But I can explain and modify every part." Then prove it by walking through the code.
