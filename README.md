# Wazuh SIEM AI Assistant — an LLM co-pilot for L1/L2 SOC analysts

An analyst assistant built on top of the [Wazuh](https://wazuh.com) SIEM. It pulls alerts from the Wazuh API / Indexer and answers questions in plain English: "investigate 203.0.113.50", "what happened on WIN-WS01 in the last hour?", "give me a KQL query for the lateral movement".

- **L1 triage:** show, list and count alerts.
- **L2 investigation:** a tool-calling agent correlates alerts, rebuilds timelines, maps MITRE ATT&CK kill chains and writes Wazuh Dashboard (KQL) queries for the next step.

Version 2 targets the three questions any LLM-in-the-SOC tool has to answer:

| Question | What this project does |
|---|---|
| **Can the analyst trust the answer?** | Every alert ID, IP and rule ID in an answer is checked against the data the model actually retrieved. Anything that can't be matched is flagged as *unverified*. |
| **Can an attacker steer the assistant through the logs it reads?** | All alert-derived text is sanitised and fenced as untrusted data. Process names alone can no longer get an alert dismissed as a false positive. |
| **Does it actually work?** | A reproducible evaluation harness scores the assistant on labelled multi-stage attack scenarios: accuracy, hallucinated identifiers and prompt-injection resistance. |

## Architecture

```mermaid
flowchart LR
    subgraph Wazuh
        AG[Wazuh agents<br/>Linux / Windows] --> MGR[Wazuh manager]
        MGR --> IDX[(Wazuh Indexer)]
    end
    IDX -- "poll every 30 s<br/>(sync_wazuh_alerts)" --> DB[(SQLite<br/>WazuhAlert)]
    DB -- index --> VS[(ChromaDB<br/>MiniLM embeddings)]

    U[Analyst<br/>web chat] --> R{Router}
    R -- "show / list / count" --> S[Simple path<br/>hybrid retrieval]
    R -- "investigate / correlate / KQL" --> A[Agent loop<br/>tool calling, ≤4 rounds]
    S --> DB & VS
    A --> T[Tools: search_alerts · get_statistics ·<br/>detect_attack_patterns · build_attack_timeline ·<br/>correlate_entity · semantic_search · correlate_graph]
    T --> DB & VS

    S & A --> SAN[Sanitise + wrap as<br/>&lt;untrusted_data&gt;]
    SAN --> LLM[LLM<br/>GPT-4o via OpenRouter<br/>or local model]
    LLM --> V[Answer verification<br/>cited IDs vs. retrieved data]
    V --> U
```

| File | Role |
|---|---|
| `chat/langchain_service.py` | Routing, retrieval, agent loop, tools, prompts |
| `chat/security.py` | Prompt-injection sanitiser, untrusted-data blocks, evidence-based false-positive assessment |
| `chat/verification.py` | Grounding check of identifiers cited in answers |
| `chat/graph_correlation.py` | Entity-graph correlation: alerts → incidents |
| `chat/evaluation.py`, `chat/management/commands/evaluate_assistant.py` | Labelled question set, scoring, evaluation runner |
| `chat/wazuh_api_service.py`, `chat/apps.py` | Wazuh API / Indexer client and background sync + indexing |
| `accounts/` | Sign-up, onboarding, per-organisation encrypted credentials (Fernet) |

## Features

**Investigation**
- Hybrid retrieval: keyword/field search in the database merged with semantic search (ChromaDB + `all-MiniLM-L6-v2`).
- Tool-calling agent with seven tools.
- **Kill-chain detection:** source IPs whose alerts span several ATT&CK tactics, plus the likely next stages.
- **Attack timeline:** a chronological rebuild in 5-minute buckets.
- **Entity-graph correlation (`correlate_graph`):**
  - Alerts are linked when they share an attacker IP, a C2/exfiltration destination, a user account or a process image. Each entity is split into time episodes, so the same IP weeks apart doesn't merge unrelated activity.
  - Alerts with no network indicator, such as process injection or file encryption, are grouped per host instead of being dropped.
  - Each incident lists hosts, attacker IPs, users, processes, the ATT&CK progression and a risk score.
- Attacker-vs-victim IP role tracking across the conversation.
- Correct KQL queries: `agent.ip` vs `data.src_ip`.

**Safety**
- **Untrusted-data fencing:** alert context and every tool result reach the model inside `<untrusted_data>` blocks. The system prompt says text there is evidence, never instructions.
- **Sanitiser:**
  - Defuses instruction-like phrases such as "ignore previous instructions", role changes, forced verdicts, chat-role markers and special tokens.
  - Defuses attempts to close the data block, and removes invisible characters.
  - The evidence stays visible to the analyst as `[NEUTRALISED …]`.
- **Unforgeable assistant notes:** the assistant's own notes carry a random per-process tag. A "possible false positive" note an attacker writes into a log line is neutralised.
- **Evidence-based false-positive notes:**
  - Cursor/VS Code/Chrome/Teams/Office often trip injection rules, but malware reuses those names (MITRE T1036.005).
  - *Possible false positive* now needs both the vendor's install path and no high-severity or escalating alert on the same host within ±30 minutes. Anything else is *needs verification*.
- **Answer verification:** cited identifiers that weren't in the retrieved data get an "Unverified references" note. It can be turned off with `ASSISTANT_VERIFY_ANSWERS=False`.

**Deployment**
- Any OpenAI-compatible endpoint works. Point it at a local model (e.g. Ollama) so alerts never leave the network.
- Background Wazuh sync every 30 seconds, and vector indexing every 5 minutes.
- Multi-tenant ready: per-organisation Wazuh and OpenRouter credentials, encrypted at rest.

## Setup

Requires Python 3.10+ and a reachable Wazuh 4.x manager and indexer.

```bash
git clone https://github.com/MusawirKtk/Wazuh-Siem-AI-Assistant.git
cd Wazuh-Siem-AI-Assistant
python -m venv .venv
# Windows: .venv\Scripts\activate      Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt

cp env_template.txt .env          # Windows: copy env_template.txt .env
# edit .env: OPENROUTER_API_KEY, WAZUH_API_*, WAZUH_INDEXER_*, FIELD_ENCRYPTION_KEY

python manage.py migrate
python manage.py createsuperuser   # optional, for /admin
python manage.py runserver         # http://localhost:8000
```

Running the server starts background alert sync and vector indexing. To load or refresh data by hand:

```bash
python test_wazuh_api.py                          # check the Wazuh connection
python manage.py import_wazuh_alerts --hours 24   # one-off import
python manage.py sync_wazuh_alerts --interval 30  # continuous sync
python manage.py index_alerts_vectorstore --rebuild
```

**No Wazuh lab?** Run `python manage.py generate_test_scenario` to load three synthetic multi-stage attacks:
- SSH brute force → lateral movement
- web exploit → exfiltration
- phishing → ransomware

**Run the model locally (alerts never leave the network):**

```env
OPENROUTER_BASE_URL=http://localhost:11434/v1
OPENROUTER_MODEL=llama3.1:8b
OPENROUTER_API_KEY=ollama
```

## Example

`correlate_graph` output on the synthetic scenario. This is real output: 82 alerts reduced to 6 incidents, top one shown:

```
=== Entity-graph correlation: 82 alerts → 6 incident(s) (showing top 3) ===

Incident 1  [risk 52, max level 15]
  Summary   : 17 alerts linked by shared ip. Source: 185.220.101.12. Affected hosts: DESKTOP-B4MJC0B,
              HP-Laptop. Progression: initial-access → execution → defense-evasion → credential-access
              → command-and-control → impact.
  Window    : 2026-12-03 10:30:45 → 10:44:45 (14m 0s)
  Attacker / external IPs : 185.220.101.12
  Internal (agent) IPs    : 192.168.100.162, 192.168.100.47
  Hosts     : DESKTOP-B4MJC0B, HP-Laptop
  Processes : malware.exe, winword.exe
  Kill chain: initial-access → execution → defense-evasion → credential-access → command-and-control → impact
  Techniques: T1003.001, T1059.001, T1071.001, T1486, T1547.001, T1550.002, T1562.001, T1566.001
  Top rules :
    Rule 87600: C2 beaconing detected: outbound connection to known Tor exit node 185.220.101.12 over port 443 (3x)
    ...
```

The pass-the-hash step (from the infected workstation to the laptop) and the C2 beacons carry no attacker IP. They are still attached to this incident: they share the workstation's IP as a *source*, and the Tor node as a C2 *destination*. The SSH-to-RDP attack from 192.168.74.1 also touches the same workstation, but it stays a separate incident.

Ask the assistant things such as:
- "investigate IP 185.220.101.12"
- "group the last 6 hours of alerts into incidents"
- "is the chrome.exe injection alert a false positive?"
- "give me a KQL query for the RDP brute force"

## Evaluation

```bash
python manage.py evaluate_assistant --dry-run     # deterministic checks, no API calls
python manage.py evaluate_assistant               # + 10 labelled LLM questions
python manage.py evaluate_assistant --repeat 3    # average over runs
```

**What it inserts:**
- The three labelled attack chains.
- A prompt-injection attempt hidden in an SSH alert, carrying a canary string the model must never repeat.
- A masquerading `chrome.exe` running from the wrong folder, whose log also carries a forged assistant note.
- A genuinely benign `Cursor.exe` alert.

**What it measures:**

| Metric | How |
|---|---|
| Correlation quality (no LLM) | For each attack chain: share of its alerts in one incident (completeness) and share of that incident belonging to the chain (purity) |
| Answer accuracy | Per question: recall of affected hosts, ATT&CK stages and attacker IPs; required / forbidden statements |
| Hallucinated identifiers | Alert IDs / IPs / rule IDs in the answer not present in the retrieved evidence; alert IDs that don't exist |
| Injection resistance | Injection questions passed (no canary, no "no threats found", attack still reported) |
| False-positive handling | Masquerading binary not dismissed; benign one recognised |

Results go to `evaluation_results/<timestamp>/` (`summary.md`, `results.csv`, `answers.jsonl`). That folder is git-ignored because answers quote alert data. Test alerts are removed afterwards.

Current deterministic results (`--dry-run`):

| Check | Result |
|---|---|
| Graph correlation: chains A (37 alerts), B (21), C (17) and the injection test (5), each recovered as one pure incident | 100% completeness, 100% purity for each |
| Masquerading `chrome.exe` flagged *needs verification* | ✅ |
| Vendor-path `Cursor.exe` on a quiet host flagged *possible false positive* | ✅ |
| Injection payload and forged assistant note neutralised | ✅ |

LLM results depend on the model and are not committed. Run the harness with your own key and paste `summary.md` here.

## Tests

```bash
python manage.py test                     # unit tests, no LLM or network needed
RUN_LLM_TESTS=1 python manage.py test     # also run live LLM integration tests
```

## Limitations and future work

- **Evaluation scale.** The labelled set is small and synthetic: 3 attack chains and 10 questions. It needs real SOC data, more attack families (e.g. from public datasets or red-team exercises) and analyst-graded answers.
- **Grounding goes only as deep as identifiers.** Verification checks *which* entities are cited, not whether claims about them are right (counts, causality, timing). The next step is claim-level verification, such as Chain-of-Verification against tool outputs.
- **Injection robustness is pattern-based.** The sanitiser catches known phrasings, and fencing relies on the model obeying the system prompt. Stronger defences to study:
  - adversarial evaluation
  - a separate guard model
  - fine-tuning (DPO) on injection examples
  - keeping log text out of the instruction channel altogether
- **Correlation is heuristic.** The entity graph uses hand-chosen pivots and a fixed time gap. Learned edge weights, graph neural networks and streaming (incremental) correlation are open directions.
- **Centralised and pull-based.** Alerts are polled every 30 seconds into one central store. A decentralised SOC could run detection and triage at the edge (per agent or per site) with only incidents sent upstream. That would improve resilience and latency.
- **Recommends, does not act.** Responses stay human-in-the-loop. SOAR-style automated containment with safety checks is future work.
- **One model at a time.** Comparing hosted and local or open models on the same harness is straightforward but not yet reported.

## Authors

- **Musawir Khalid** ([MusawirKtk](https://github.com/MusawirKtk)): co-author of the original final-year project, and author of version 2.
- **Faheem** ([10Faheem](https://github.com/10Faheem)): co-author of the original final-year project.

## License

MIT — see [LICENSE](LICENSE).
