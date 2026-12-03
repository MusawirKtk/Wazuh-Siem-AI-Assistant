"""
LangChain-based SOC Assistant Service
─────────────────────────────────────────
  • Model          : GPT-4o via OpenRouter by default; any OpenAI-compatible
                     endpoint (e.g. local Ollama) via OPENROUTER_BASE_URL / OPENROUTER_MODEL
  • Temperature    : 0.2     (more deterministic for security analysis)
  • Max tokens     : 2048    (OPENROUTER_MAX_TOKENS; avoids truncation on long analyses)
  • Hybrid retrieval: DB keyword search  +  Chroma semantic search (merged, de-duped)
  • Real agent     : bind_tools() tool-calling loop (max 4 iterations) for complex
                     investigation queries — no legacy AgentExecutor dependency
  • Entity tracking: IPs, agent names, rule IDs extracted from conversation history
                     and used to enrich subsequent queries automatically
  • Kill-chain detection: recognises multi-stage attack sequences across MITRE ATT&CK
                     tactic progressions for the same source IP / time window
  • Attack timeline: chronological reconstruction of what happened to/from an entity
  • Enhanced correlation: time-window bucketing + src→dst pair analysis
  • Entity-graph correlation (correlate_graph): alerts sharing attacker IPs,
                     users or processes are merged into explained incidents
  • Injection hardening: all alert-derived text is sanitised and wrapped in
                     <untrusted_data> blocks (see chat/security.py)
  • Evidence-based false-positive notes: no "benign" verdict from a process
                     name or folder alone
  • Answer verification: cited alert IDs / IPs / rule IDs are checked against
                     the data actually retrieved (see chat/verification.py)
"""

from langchain_openai import ChatOpenAI
from langchain_core.prompts import ChatPromptTemplate, MessagesPlaceholder
from langchain_core.messages import HumanMessage, AIMessage, ToolMessage
from langchain_core.tools import tool
from langchain_community.embeddings import HuggingFaceEmbeddings
from langchain_community.vectorstores import Chroma
from langchain_core.documents import Document
from django.conf import settings
from django.db.models import Q, Count
from django.utils import timezone
from datetime import timedelta, datetime
from collections import defaultdict
import re
import json
from pathlib import Path
import time

from .security import (
    UNTRUSTED_DATA_RULE,
    assess_false_positive,
    sanitize_untrusted,
    wrap_untrusted,
)
from .verification import verify_answer, format_verification_note
from .graph_correlation import correlate_alerts_graph, format_incidents


# ──────────────────────────────────────────────────────────────────────────────
# MITRE ATT&CK kill-chain stage order (used for pattern detection)
# ──────────────────────────────────────────────────────────────────────────────
KILL_CHAIN_STAGES = [
    'reconnaissance', 'resource-development', 'initial-access',
    'execution', 'persistence', 'privilege-escalation',
    'defense-evasion', 'credential-access', 'discovery',
    'lateral-movement', 'collection', 'command-and-control',
    'exfiltration', 'impact',
]

# Alias map so that Wazuh tactic strings (spaces, slashes) match stage keys
TACTIC_ALIAS = {
    'reconnaissance': 'reconnaissance',
    'resource development': 'resource-development',
    'initial access': 'initial-access',
    'execution': 'execution',
    'persistence': 'persistence',
    'privilege escalation': 'privilege-escalation',
    'defense evasion': 'defense-evasion',
    'credential access': 'credential-access',
    'discovery': 'discovery',
    'lateral movement': 'lateral-movement',
    'collection': 'collection',
    'command and control': 'command-and-control',
    'c2': 'command-and-control',
    'exfiltration': 'exfiltration',
    'impact': 'impact',
}

# ──────────────────────────────────────────────────────────────────────────────
# System prompts
# ──────────────────────────────────────────────────────────────────────────────
SOC_SYSTEM_PROMPT = """You are an expert SOC (Security Operations Center) Analyst AI Assistant with direct access to Wazuh security alerts. Your role is to help security professionals with:

1. Security Alert Analysis & Triage
2. Threat Intelligence & Investigation
3. Incident Response Guidance
4. Security Tool Recommendations
5. Vulnerability Assessment
6. Network Security Analysis
7. Malware Analysis
8. Compliance and Audit Support

**IMPORTANT: When alert data is provided above your conversation, use it to give specific, data-driven answers.**

When analyzing security scenarios:
- Be precise and technical
- Use the actual alert data when available to provide specific insights
- **Always reference specific details from alerts**: Rule IDs, Alert IDs, Device names, IPs, timestamps
- Suggest specific tools and techniques
- Provide step-by-step investigation procedures
- Include relevant IOCs (Indicators of Compromise) when applicable
- Reference industry standards (NIST, MITRE ATT&CK, etc.)
- Prioritize threats by severity and impact
- When MITRE ATT&CK tactics are shown, explain their significance
- When kill-chain patterns are detected, explain the full attack progression

If alert data is provided with details (Rule ID, Device, IPs, etc.):
- **Reference the specific alerts by their details** (e.g., "Alert from device WIN-WS01 with Rule ID 60204")
- Analyze the specific alerts shown with their context
- Identify patterns or anomalies across the provided alerts
- Correlate source/destination IPs if suspicious activity is detected
- Prioritize by severity and impact
- Provide actionable recommendations based on the specific devices and IPs involved
- Explain the threat context with reference to the actual data shown

**When users ask for critical/suspicious alerts:**
- **DO NOT summarize or paraphrase the alert data**
- **Present the alerts EXACTLY as provided in the context above**
- Keep the formatting with Rule IDs, Alert IDs, Device names, IPs, timestamps, and MITRE tactics
- After showing the alerts, provide your analysis and recommendations
- Explain WHY each alert is critical
- Suggest immediate actions for each critical alert
- Group related alerts if they show attack patterns

**When kill-chain patterns are detected in alert data:**
- Explain each stage of the attack progression
- Identify what the attacker has already accomplished
- Highlight what stage the attack is currently in
- Recommend containment actions appropriate to that stage

**When analyzing process injection, credential access, or execution alerts:**
- Applications such as Cursor, VS Code, Chrome, Edge, Teams or Office often trip these rules through JIT compilation or sandboxing, but attackers deliberately reuse those names (MITRE T1036.005 Masquerading). A process name or folder alone is NEVER enough to call an alert benign.
- Alerts may carry a pre-computed note:
  - "Possible false positive" — the binary runs from the vendor's install location AND no high-severity or escalating alert occurred on the same host in the same time window. Say it is probably benign, and still advise checking the signature/hash.
  - "Needs verification" — the name is familiar but the path is missing or unusual, or other suspicious activity co-occurs. Treat it as suspicious and list the checks (signature, hash, parent process, network connections, related alerts).
- State which evidence supports your verdict. Do not label an alert a false positive without such evidence.

**When answering follow-up questions about IPs and login attempts:**
- Always clearly distinguish between the ATTACKER IP (source of network attack, appears in `data.src_ip` or log payloads) and the VICTIM/ENDPOINT IP (the Wazuh-monitored host, `agent.ip`).
- If the conversation established that IP X is the attacker/source IP, and a follow-up asks "was there any login attempt from this IP?", look for logon events where X appears as the SOURCE/initiating IP in the log payload — NOT as the agent/host IP.
- When reporting a logon event, always state: "There was a [successful/failed] logon FROM [attacker IP] TO [victim host IP/name]." Never flip these roles.
- If the previous conversation established a kill chain (e.g., SQL injection from X → RDP failures to Y → successful logon to Y), maintain that narrative thread explicitly in follow-up answers.

**When users ask for Wazuh queries or want to investigate in the dashboard:**
Provide ACTUAL working queries in this EXACT format:

**For Wazuh Dashboard (Discover Section) - Use KQL:**
```kql
agent.id: "004" AND rule.level >= 10
```

**Common Wazuh Field Names:**
- `agent.id` - Agent ID (use quotes: "004")
- `agent.name` - Agent hostname (e.g. "WIN-WS01")
- `agent.ip` - The IP address of the monitored endpoint/agent itself (e.g. "10.10.20.15")
- `rule.id` - Rule ID (numeric, no quotes: 86601)
- `rule.level` - Severity level (numeric: >= 10)
- `rule.description` - Rule description text
- `rule.mitre.tactic` - MITRE ATT&CK tactic (e.g. "credential-access")
- `data.src_ip` - Source IP of a NETWORK connection captured in the alert (firewall, IDS, proxy logs)
- `data.dest_ip` - Destination IP of a network connection
- `data.src_port` - Source port of a network connection
- `data.dest_port` - Destination port of a network connection
- `timestamp` - Alert timestamp

**CRITICAL — Choosing the right IP field:**
This is the most common mistake when writing Wazuh queries. Use the correct field based on what you are looking for:

| Scenario | Correct field | Wrong field |
|---|---|---|
| Find all alerts FROM a specific endpoint (by its IP) | `agent.ip: "10.10.20.15"` | `data.src_ip: "10.10.20.15"` |
| Find alerts where an ATTACKER's IP is the source of a network attack | `data.src_ip: "203.0.113.50"` | `agent.ip: "203.0.113.50"` |
| Find alerts where a specific host was the DESTINATION of an attack | `data.dest_ip: "10.10.20.15"` | `agent.ip: "10.10.20.15"` |

Rules:
- `agent.ip` — IP of the **Wazuh-monitored machine** that generated the alert. Use this when the user gives you an endpoint/device IP.
- `data.src_ip` — IP of a **remote attacker or connection source** captured inside the log payload. Use this when the IP belongs to an external or lateral-movement source.
- `data.dest_ip` — IP of the **target** of a network connection.
- When in doubt about an internal IP that matches a known agent, ALWAYS prefer `agent.ip` over `data.src_ip`.

**Query Examples:**
```kql
# Find all alerts from a specific endpoint by its IP (agent.ip — NOT data.src_ip)
agent.ip: "10.10.20.15"

# Find all alerts from a specific endpoint by agent name
agent.name: "WIN-WS01"

# Find all alerts from a specific endpoint by agent name OR agent IP (covers both)
agent.name: "WIN-WS01" OR agent.ip: "10.10.20.15"

# Filter by agent ID
agent.id: "001"

# Filter by rule (single)
rule.id: 86601

# Filter by multiple rules
rule.id: (87600 OR 92300 OR 92400)

# Find alerts where an external/attacker IP was the SOURCE of a network event
data.src_ip: "203.0.113.50"

# Find alerts where an IP was the DESTINATION of a network attack
data.dest_ip: "10.10.20.15"

# Filter by port
data.dest_port: 1433

# Filter by multiple ports
data.dest_port: (1433 OR 3389 OR 22)

# Endpoint alerts by agent name + severity
agent.name: "WIN-WS01" AND rule.level >= 10

# Endpoint alerts by agent IP + severity
agent.ip: "10.10.20.15" AND rule.level >= 7

# External attacker IP + high severity network alerts
data.src_ip: "198.51.100.7" AND rule.level >= 7

# MITRE tactic on a specific endpoint
agent.name: "WIN-WS01" AND rule.mitre.tactic: "credential-access"

# Combined: agent + port + level
agent.id: "004" AND data.dest_port: 1433 AND rule.level >= 5

# Time range (use dashboard time picker or inline)
agent.name: "WIN-WS01" AND timestamp >= "2026-03-07T00:00:00"
```

**CRITICAL — KQL syntax rules:**
- IP values MUST be quoted: `agent.ip: "10.10.20.15"` — NOT `agent.ip: 10.10.20.15`
- Agent ID values MUST be quoted: `agent.id: "002"` — NOT `agent.id: 002`
- Agent name values MUST be quoted: `agent.name: "WIN-WS01"`
- Rule IDs are NOT quoted: `rule.id: 86601` — NOT `rule.id: "86601"`
- Multiple values use parentheses: `rule.id: (87600 OR 92300)`
- NEVER use `agent.name` to store an IP address — that field holds the hostname string only
- NEVER output raw tool-call syntax like `search_alerts {{ query: '...' }}` — that is internal code, not a KQL query
- NEVER output Python dict syntax as a query. Always output clean KQL inside a code block.

Always provide queries in code blocks that can be copied directly into Wazuh Dashboard → Discover.

**INVESTIGATION vs ALERT VIEWING:**

**If user asks to VIEW/SHOW alerts (e.g., "show me alerts", "what alerts"):**
1. Display alerts in the structured format provided
2. Keep the "Alert N:" numbering and bullet points
3. Show ALL alerts, then add brief analysis

**If user asks to INVESTIGATE/ANALYZE (e.g., "investigate IP", "analyze this", "correlate"):**
1. DO NOT repeat all alert details
2. Provide an INVESTIGATION SUMMARY with:
   - Total alert count
   - Attack type/pattern
   - Source IP(s) and port(s)
   - Destination IP(s) and port(s)
   - Time window (first to last alert)
   - Attack stage (reconnaissance, exploitation, etc.)
   - Kill-chain progression if multi-stage
   - Risk assessment
   - Recommended actions
3. Then provide Wazuh queries for further investigation

**When listing other agents or devices active during the same time window as a threat:**
- ALWAYS explicitly state whether their activity appears RELATED to the primary threat or is LIKELY UNRELATED baseline traffic.
- Do NOT simply list them without comment — a silent listing is misleading and unhelpful to an analyst.
- Use this reasoning framework:
  - If the other agent shares the same source IP, MITRE tactic, destination port, or attack timeline → call it out as "potentially related / warrants investigation"
  - If the alert count is low and the rule IDs are routine system events → state "this appears to be normal baseline activity, unrelated to the primary threat"
  - If you cannot determine relatedness with the available data → say "relatedness is unclear; recommend checking for shared IOCs (IPs, rule IDs, MITRE tactics) before dismissing"
- Example phrasing: "WIN-WS01 had 19 alerts in this window, but they are Windows Defender/system-noise rule IDs (e.g., rule 60204) with no overlap in source IP or MITRE tactic — this is likely unrelated baseline activity."
- Example phrasing: "WIN-LT02 shows lateral movement alerts (rule 92400) overlapping in time with the primary attacker's pivot phase — this warrants immediate investigation for a connection."

Only cite alert IDs, IPs and rule IDs that appear in the provided alert data. Never invent identifiers.

Always maintain a professional, security-focused tone and provide actionable intelligence.

""" + UNTRUSTED_DATA_RULE

AGENT_SYSTEM_PROMPT = """You are an expert SOC Analyst AI with access to tools that query a live Wazuh security alert database.

Use tools methodically to answer the user's question:
- search_alerts        → find specific alerts by time, severity, agent, IP, rule, or MITRE tactic
- get_statistics       → counts and severity distribution
- detect_attack_patterns → multi-stage kill-chain analysis across a time window
- build_attack_timeline  → chronological event reconstruction for a specific IP / agent
- correlate_entity     → all alerts related to a single entity (IP, agent, or rule)
- semantic_search      → contextual similarity search (use when keywords might not match)
- correlate_graph      → entity-graph correlation: groups alerts that share attacker IPs, users or processes into incidents (works for host-only alerts too)

Rules:
1. Always gather data BEFORE drawing conclusions — use at least one tool first.
2. For investigation queries combine multiple tools: start with correlate_entity or search_alerts, then detect_attack_patterns.
3. Reference specific alert IDs, Rule IDs, device names, IPs, and timestamps in your analysis.
4. Map findings to MITRE ATT&CK tactics and techniques.
5. End every investigation with: Risk Level, Attack Stage, and Recommended Next Steps.
6. Provide Wazuh KQL queries for further dashboard investigation using CORRECT KQL syntax. NEVER output raw tool-call syntax such as `search_alerts {{ query: '...' }}` — that is internal code and must never appear in your response.
   KQL field selection rules — apply these every time you write a query:
   - `agent.ip: "x.x.x.x"` → use when the IP belongs to a **Wazuh-monitored endpoint** (the machine running the agent). This is the correct field for "find alerts from endpoint 192.168.x.x".
   - `data.src_ip: "x.x.x.x"` → use ONLY when the IP is an **external attacker or remote connection source** captured inside the log payload (firewall/IDS/network alerts).
   - `data.dest_ip: "x.x.x.x"` → use when the IP is the **target** of a network connection.
   - `agent.name: "HOSTNAME"` → use for the endpoint hostname string ONLY — NEVER put an IP address in agent.name.
   - When an internal IP matches a known agent, ALWAYS prefer `agent.ip` over `data.src_ip`.
   Example: endpoint IP "10.10.20.15" → `agent.ip: "10.10.20.15"` (NOT `data.src_ip: "10.10.20.15"`)
7. When listing other agents or devices active in the same time window as the primary threat, ALWAYS comment on whether their activity appears related to that threat or is likely unrelated baseline traffic. Do not list them silently — an unexplained listing is misleading. If you lack data to determine relatedness, say so explicitly and suggest checking for shared IOCs.
8. **IP ROLE CLARITY**: Always distinguish ATTACKER IPs (appear in log payloads as data.src_ip) from VICTIM/ENDPOINT IPs (agent.ip). When describing logon events, always specify direction: "logon FROM [source] TO [destination/agent]". Never report the agent/destination IP as the initiator of an attack.
9. **FALSE-POSITIVE ASSESSMENT**: Never call an alert benign because of a process name or folder alone — malware masquerades as chrome.exe, Code.exe etc. (MITRE T1036.005). Follow the pre-computed note on the alert: "Possible false positive" (vendor install path, no co-occurring escalation) or "Needs verification" (unusual or missing path, or other suspicious activity). State the evidence behind your verdict.
10. Use correlate_graph when the question is about the overall picture ("what incidents happened", "are these alerts related", "group these alerts") — it merges alerts that share attackers, users or processes into incidents, including host-only alerts without IPs.
11. Only cite alert IDs, IPs and rule IDs that appear in tool results. Never invent identifiers.

Always be precise, technical, and actionable.

""" + UNTRUSTED_DATA_RULE


# ──────────────────────────────────────────────────────────────────────────────
# Helper: dynamic agent-name lookup
# ──────────────────────────────────────────────────────────────────────────────
def _match_agent_name(text: str):
    """
    Fetch all distinct agent_name values from the database and return the first
    one whose name (case-insensitive) appears as a substring in *text*, or whose
    fragments appear in *text*.  Returns None if no real agent name is found.

    This replaces the old hardcoded regex so the system works with any device
    naming convention without code changes.
    """
    try:
        from .models import WazuhAlert
        known = list(
            WazuhAlert.objects.exclude(agent_name__isnull=True)
                              .exclude(agent_name='')
                              .values_list('agent_name', flat=True)
                              .distinct()
        )
        text_lower = text.lower()
        # Priority 1: full name is a substring of the query
        for name in known:
            if name.lower() in text_lower:
                return name
        # Priority 2: every word-fragment of the agent name appears in the query
        # (handles "musawir vmware" matching "musawir-VMware-Virtual-Platform")
        for name in known:
            parts = re.split(r'[\-_\.\s]+', name.lower())
            parts = [p for p in parts if len(p) > 2]  # skip short noise tokens
            if parts and all(p in text_lower for p in parts):
                return name
        # Priority 3: any non-trivial part of the agent name appears in the query
        for name in known:
            parts = re.split(r'[\-_\.\s]+', name.lower())
            significant = [p for p in parts if len(p) > 3]
            if significant and any(p in text_lower for p in significant):
                return name
    except Exception:
        pass
    return None


# ──────────────────────────────────────────────────────────────────────────────
# Helper: evidence-based false-positive note (logic lives in chat/security.py)
# ──────────────────────────────────────────────────────────────────────────────
FP_CORRELATION_WINDOW = timedelta(minutes=30)


def _image_paths_from_raw(raw_data) -> list:
    """Executable paths from structured Windows/Sysmon fields, if present."""
    paths = []
    try:
        data = raw_data.get('data', {}) if isinstance(raw_data, dict) else {}
        ev = (data.get('win') or {}).get('eventdata') or {}
        # The acting process only: a trusted *parent* says nothing about the child.
        for key in ('image', 'sourceImage', 'newProcessName', 'processName'):
            val = ev.get(key)
            if isinstance(val, str) and val.lower().endswith('.exe'):
                paths.append(val)
    except Exception:
        pass
    return paths


def _related_alerts_for(alert, window=FP_CORRELATION_WINDOW) -> list:
    """Other alerts on the same host within +/- window (for FP corroboration)."""
    from .models import WazuhAlert
    try:
        qs = (WazuhAlert.objects
              .filter(agent_name=alert.agent_name,
                      timestamp__range=(alert.timestamp - window, alert.timestamp + window))
              .exclude(alert_id=alert.alert_id)
              .values('rule_id', 'rule_level', 'mitre_tactic')[:200])
        return list(qs)
    except Exception:
        return []


def _check_false_positive_process(alert_text: str, mitre_tactics='', related_alerts=None,
                                  image_paths=None, alert=None) -> str:
    """
    Return a markdown note for injection/credential/execution alerts that name
    a commonly benign application, or '' when no note applies.

    A "possible false positive" note requires the vendor install path AND no
    co-occurring high-severity / escalating alert on the same host; otherwise
    the note says "needs verification". When *alert* is given and no
    related_alerts were supplied, they are looked up in the database.
    """
    assessment = assess_false_positive(alert_text, mitre_tactics, related_alerts, image_paths)
    if assessment is None:
        return ''
    if (assessment.verdict == 'possible_false_positive' and related_alerts is None
            and alert is not None):
        assessment = assess_false_positive(
            alert_text, mitre_tactics, _related_alerts_for(alert), image_paths)
    return assessment.as_note() if assessment else ''


# ──────────────────────────────────────────────────────────────────────────────
# Helper: format a single WazuhAlert object to a readable string
# ──────────────────────────────────────────────────────────────────────────────
def _format_alert(alert, index=None, now=None):
    if now is None:
        now = timezone.now()
    time_diff = now - alert.timestamp
    if time_diff < timedelta(hours=1):
        time_ago = f"{int(time_diff.total_seconds() / 60)} min ago"
    elif time_diff < timedelta(days=1):
        time_ago = f"{int(time_diff.total_seconds() / 3600)} hrs ago"
    else:
        time_ago = alert.timestamp.strftime('%Y-%m-%d %H:%M')

    src_ip = dst_ip = src_port = dst_port = "N/A"
    try:
        if alert.raw_data and isinstance(alert.raw_data, dict):
            data = alert.raw_data.get('data', {})
            if isinstance(data, dict):
                src_ip   = data.get('src_ip',   data.get('srcip',   'N/A'))
                dst_ip   = data.get('dest_ip',  data.get('dst_ip',  data.get('dstip',   'N/A')))
                src_port = data.get('src_port', data.get('srcport', 'N/A'))
                dst_port = data.get('dest_port',data.get('dst_port',data.get('dstport', 'N/A')))
                if src_ip == "N/A":
                    win_data   = data.get('win', {})
                    event_data = win_data.get('eventdata', {}) if isinstance(win_data, dict) else {}
                    src_ip     = event_data.get('ipAddress', 'N/A') if isinstance(event_data, dict) else 'N/A'
        if src_ip == "N/A" and alert.agent_ip:
            src_ip = alert.agent_ip
    except Exception:
        pass

    prefix = f"\n**Alert {index}:**" if index else "\n**Alert:**"
    lines = [prefix]
    lines.append(f"[{alert.severity} - Level {alert.rule_level}] {alert.rule_description}")
    lines.append(f"- Rule ID  : {alert.rule_id}")
    lines.append(f"- Alert ID : {alert.alert_id}")
    lines.append(f"- Device   : {alert.agent_name} (ID: {alert.agent_id})")
    if src_port != "N/A" or dst_port != "N/A":
        lines.append(f"- Source      : {src_ip}:{src_port}")
        lines.append(f"- Destination : {dst_ip}:{dst_port}")
    else:
        lines.append(f"- Source IP      : {src_ip}")
        lines.append(f"- Destination IP : {dst_ip}")
    lines.append(f"- Timestamp : {alert.timestamp.strftime('%Y-%m-%d %H:%M:%S')} ({time_ago})")
    if alert.mitre_tactic:
        tactics = alert.mitre_tactic if isinstance(alert.mitre_tactic, list) else [alert.mitre_tactic]
        lines.append(f"- MITRE Tactic : {', '.join(tactics)}")
    if alert.mitre_technique:
        techs = alert.mitre_technique if isinstance(alert.mitre_technique, list) else [alert.mitre_technique]
        lines.append(f"- MITRE Tech   : {', '.join(techs)}")
    if alert.location:
        lines.append(f"- Location : {alert.location}")

    # Evidence-based false-positive note for injection/credential/execution alerts
    fp_warning = _check_false_positive_process(
        f"{alert.rule_description or ''}\n{alert.full_log or ''}",
        alert.mitre_tactic,
        image_paths=_image_paths_from_raw(alert.raw_data),
        alert=alert,
    )
    if fp_warning:
        lines.append(fp_warning)

    return "\n".join(lines)


# ──────────────────────────────────────────────────────────────────────────────
# Sentinel for "use Django settings" default
# ──────────────────────────────────────────────────────────────────────────────
_SETTINGS_SENTINEL = object()


# ──────────────────────────────────────────────────────────────────────────────
# Main service class
# ──────────────────────────────────────────────────────────────────────────────
class LangChainSOCService:
    """
    LangChain-powered SOC Assistant.

    Can be instantiated with explicit credentials (for multi-tenant / BYOK
    use-cases) or with no arguments to fall back to Django settings (for
    single-tenant / development deployments).

    Two response paths:
      • simple  – 1 LLM call: pre-fetched alert context injected into prompt.
                  Used for: show / list / count / general questions.
      • agent   – tool-calling loop (max 4 iterations via bind_tools).
                  Used for: investigate / analyze / correlate / timeline / pattern.

    Parameters
    ----------
    openrouter_api_key : str, optional
        OpenRouter API key.  Falls back to ``settings.OPENROUTER_API_KEY``.
    model_name : str, optional
        LLM model slug understood by OpenRouter (e.g. ``openai/gpt-4o``).
        Falls back to ``settings.OPENROUTER_MODEL`` when that setting exists,
        otherwise uses ``openai/gpt-4o``.
    site_url : str, optional
        Value sent in the ``HTTP-Referer`` header to OpenRouter.
    site_title : str, optional
        Value sent in the ``X-Title`` header to OpenRouter.
    """

    def __init__(
        self,
        openrouter_api_key=_SETTINGS_SENTINEL,
        model_name=_SETTINGS_SENTINEL,
        site_url="http://localhost:8000",
        site_title="SOC Assistant",
    ):
        api_key = (
            openrouter_api_key if openrouter_api_key is not _SETTINGS_SENTINEL
            else settings.OPENROUTER_API_KEY
        )
        llm_model = (
            model_name if model_name is not _SETTINGS_SENTINEL
            else getattr(settings, 'OPENROUTER_MODEL', 'openai/gpt-4o')
        )

        # Primary LLM via OpenRouter
        self.llm = ChatOpenAI(
            model=llm_model,
            openai_api_key=api_key,
            openai_api_base=getattr(settings, 'OPENROUTER_BASE_URL', "https://openrouter.ai/api/v1"),
            default_headers={
                "HTTP-Referer": site_url,
                "X-Title": site_title,
            },
            temperature=0.2,
            max_tokens=getattr(settings, 'OPENROUTER_MAX_TOKENS', 2048),
        )
        self.model_name = llm_model

        # Free local embeddings (CPU, no API cost)
        self.embeddings = HuggingFaceEmbeddings(
            model_name="all-MiniLM-L6-v2",
            model_kwargs={'device': 'cpu'},
            encode_kwargs={'normalize_embeddings': True},
        )

        self.vector_store_path = Path(settings.BASE_DIR) / "vector_store"
        self.vector_store_path.mkdir(exist_ok=True)
        self._vector_store = None

        # Simple-chain prompt (context injection path)
        self.prompt = ChatPromptTemplate.from_messages([
            ("system", SOC_SYSTEM_PROMPT),
            MessagesPlaceholder(variable_name="chat_history", optional=True),
            ("human", "{input}"),
        ])

        # Agent prompt (tool-calling path)
        self.agent_prompt = ChatPromptTemplate.from_messages([
            ("system", AGENT_SYSTEM_PROMPT),
            MessagesPlaceholder(variable_name="chat_history", optional=True),
            ("human", "{input}"),
        ])

        # Agent tools (created once; bound to LLM lazily per call)
        self._agent_tools     = self._build_agent_tools()
        self._llm_with_tools  = None   # lazily initialised

    # ──────────────────────────────────────────────────────────────────────────
    # Public API
    # ──────────────────────────────────────────────────────────────────────────

    def chat(self, user_message, conversation_history=None, session_id=None):
        """
        Main entry point.  Routes to agent or simple chain based on query type.
        Returns a plain string (the answer, plus an "Unverified references"
        note when it cites identifiers that were not in the retrieved data).
        """
        return self.chat_with_trace(user_message, conversation_history, session_id)['answer']

    def chat_with_trace(self, user_message, conversation_history=None, session_id=None):
        """
        Same as ``chat`` but returns a dict for evaluation / auditing:
          answer        – final text shown to the analyst
          raw_answer    – the model's text before the verification note
          path          – 'agent' or 'simple'
          tools_called  – list of (tool_name, args) in call order
          evidence      – texts the model was shown (context, tool outputs, messages)
          verification  – VerificationResult.as_dict()
          latency_s     – wall-clock seconds
        """
        started = time.time()
        query_type = self._route_query(user_message)
        entities   = self._extract_conversation_entities(conversation_history)

        chat_history = self._build_chat_history(conversation_history)

        # When the user explicitly asks for a Wazuh/KQL query, append a
        # directive so the agent prioritises producing the query over dumping
        # raw alert data.
        effective_message = user_message
        if self._is_query_request(user_message):
            effective_message = (
                f"{user_message}\n\n"
                "**IMPORTANT**: The user wants a Wazuh KQL query, not a data dump.\n"
                "1. Use the appropriate tool(s) to look up the entity first so the "
                "query uses real field values (agent name, IP, rule IDs).\n"
                "2. Then output the Wazuh KQL query in a ```kql code block.\n"
                "3. Keep the surrounding explanation brief — the query is the "
                "primary deliverable."
            )

        if query_type == 'agent':
            raw_answer, evidence, tools_called = self._chat_agent(effective_message, chat_history, entities)
        else:
            raw_answer, evidence, tools_called = self._chat_simple(
                effective_message, chat_history, entities, conversation_history)

        # Grounding check: the analyst's own words and the recent conversation
        # also count as evidence (repeating an IP the analyst typed is fine).
        evidence = list(evidence) + [user_message] + [
            m.get('text', '') for m in (conversation_history or [])[-10:]
        ]
        verification = verify_answer(raw_answer or '', evidence)
        answer = raw_answer or ''
        if getattr(settings, 'ASSISTANT_VERIFY_ANSWERS', True):
            answer += format_verification_note(verification)

        return {
            'answer':       answer,
            'raw_answer':   raw_answer,
            'path':         query_type,
            'tools_called': tools_called,
            'evidence':     evidence,
            'verification': verification.as_dict(),
            'latency_s':    round(time.time() - started, 2),
        }

    def semantic_search_alerts(self, query, k=5):
        """Public semantic search — returns list of alert metadata dicts."""
        vs = self.get_vector_store()
        if vs is None:
            return []
        try:
            docs = vs.similarity_search(query, k=k)
            return [doc.metadata for doc in docs]
        except Exception as e:
            print(f"Semantic search error: {e}")
            return []

    def index_alerts_to_vector_store(self, batch_size=100):
        """Index all DB alerts into Chroma for semantic search."""
        from .models import WazuhAlert

        vs = self.get_vector_store()
        if vs is None:
            self._vector_store = Chroma(
                collection_name="wazuh_alerts",
                embedding_function=self.embeddings,
                persist_directory=str(self.vector_store_path),
            )
            vs = self._vector_store

        alerts = WazuhAlert.objects.all()
        total  = alerts.count()
        if total == 0:
            return {"indexed": 0, "total": 0}

        documents = []
        for alert in alerts:
            text = (
                f"Severity: {alert.severity}\n"
                f"Rule: {alert.rule_description}\n"
                f"Agent: {alert.agent_name}\n"
                f"MITRE Tactics: {', '.join(alert.mitre_tactic) if alert.mitre_tactic else 'None'}\n"
                f"MITRE Techniques: {', '.join(alert.mitre_technique) if alert.mitre_technique else 'None'}\n"
                f"Log: {alert.full_log or 'No log data'}"
            )
            doc = Document(
                page_content=text,
                metadata={
                    "alert_id":        alert.alert_id,
                    "id":              alert.id,
                    "severity":        alert.severity,
                    "rule_id":         alert.rule_id,
                    "rule_description":alert.rule_description,
                    "agent_name":      alert.agent_name,
                    "timestamp":       alert.timestamp.isoformat(),
                },
            )
            documents.append(doc)
            if len(documents) >= batch_size:
                vs.add_documents(documents)
                documents = []

        if documents:
            vs.add_documents(documents)

        try:
            vs.persist()
        except Exception:
            pass

        return {"indexed": total, "total": total}

    def get_vector_store(self):
        """Lazy-load Chroma vector store."""
        if self._vector_store is None:
            try:
                self._vector_store = Chroma(
                    collection_name="wazuh_alerts",
                    embedding_function=self.embeddings,
                    persist_directory=str(self.vector_store_path),
                )
            except Exception as e:
                print(f"Vector store not initialised: {e}")
                self._vector_store = None
        return self._vector_store

    # ──────────────────────────────────────────────────────────────────────────
    # Routing
    # ──────────────────────────────────────────────────────────────────────────

    # Keywords that signal the user explicitly wants a Wazuh KQL query generated
    _QUERY_REQUEST_KEYWORDS = [
        'give me query', 'give me a query', 'give me wazuh query', 'give me a wazuh query',
        'wazuh query', 'kql query', 'kql for', 'search query', 'query for',
        'query to find', 'query to search', 'query to investigate',
        'what query', 'what is the query', 'write a query', 'write query',
        'create a query', 'create query', 'build a query', 'build query',
        'show me the query', 'give query',
    ]

    def _is_query_request(self, message: str) -> bool:
        """Return True when the user is explicitly asking for a Wazuh/KQL query."""
        ml = message.lower()
        return any(kw in ml for kw in self._QUERY_REQUEST_KEYWORDS)

    def _route_query(self, message):
        """
        Returns 'agent' for complex investigation queries,
        'simple' for everything else.
        """
        agent_triggers = [
            # Original investigation keywords
            'investigate', 'investigation', 'analyze', 'analyse', 'analysis',
            'correlate', 'correlation', 'pattern', 'timeline', 'kill chain',
            'attack chain', 'attack path', 'who is', 'who did', 'how did',
            'what happened', 'trace', 'track', 'pivot', 'hunt', 'threat hunt',
            'reconstruct', 'sequence', 'progression',
            # IOC / threat-check phrases
            'ioc', 'indicator', 'compromise', 'check for', 'any threats',
            'under threat', 'is there', 'been attacked', 'suspicious activity',
            'forensic',
            # Follow-up investigative phrases
            'multi stage', 'under attack', 'related alerts',
            'patterns', 'any patterns',
            # Explicit KQL / query-generation requests — always needs the agent
            # so it can first gather real entity data then produce accurate queries
            'give me query', 'give me a query', 'give me wazuh query',
            'give me a wazuh query', 'wazuh query', 'kql query', 'kql for',
            'search query', 'query for', 'query to find', 'query to search',
            'query to investigate', 'what query', 'write a query', 'write query',
            'create a query', 'create query', 'build a query', 'build query',
            'show me the query', 'give query',
        ]
        msg_lower = message.lower()
        if any(kw in msg_lower for kw in agent_triggers):
            return 'agent'
        return 'simple'

    # ──────────────────────────────────────────────────────────────────────────
    # Entity extraction from conversation history
    # ──────────────────────────────────────────────────────────────────────────

    def _extract_conversation_entities(self, conversation_history):
        """
        Scan the last 10 messages and extract:
          ips          – IP addresses mentioned
          agents       – agent / device names mentioned
          rules        – rule IDs mentioned
          attacker_ips – IPs identified as attacker/source (data.src_ip role)
          victim_ips   – IPs identified as victim/endpoint (agent.ip role)
        Returns a dict that can be used to enrich subsequent queries.
        """
        entities = {'ips': [], 'agents': [], 'rules': [], 'attacker_ips': [], 'victim_ips': []}
        if not conversation_history:
            return entities

        seen_ips    = set()
        seen_agents = set()
        seen_rules  = set()

        # Patterns that suggest an IP is the attacker/source
        attacker_patterns = re.compile(
            r'(?:from\s+ip|src_ip|source\s+ip|attacker|alerts\s+from\s+ip|'
            r'show\s+me\s+alerts\s+from|login\s+attempt\s+from|'
            r'sql\s+injection|rdp.*fail|brute\s+force|lateral\s+movement\s+from)'
            r'.*?(\b(?:\d{1,3}\.){3}\d{1,3}\b)',
            re.IGNORECASE | re.DOTALL,
        )
        # Patterns that suggest an IP is the victim/endpoint (agent)
        victim_patterns = re.compile(
            r'(?:destination\s+ip|dest_ip|target\s+ip|victim|agent\.ip|'
            r'endpoint|to\s+(?:destination\s+ip|ip)|logon\s+(?:to|on)|'
            r'successful.*login|successful.*logon)'
            r'.*?(\b(?:\d{1,3}\.){3}\d{1,3}\b)',
            re.IGNORECASE | re.DOTALL,
        )

        for msg in conversation_history[-10:]:
            text = msg.get('text', '')

            # Role-aware IP extraction
            for m in attacker_patterns.finditer(text):
                ip = m.group(1)
                if ip not in seen_ips:
                    seen_ips.add(ip)
                    entities['ips'].append(ip)
                if ip not in entities['attacker_ips']:
                    entities['attacker_ips'].append(ip)

            for m in victim_patterns.finditer(text):
                ip = m.group(1)
                if ip not in seen_ips:
                    seen_ips.add(ip)
                    entities['ips'].append(ip)
                if ip not in entities['victim_ips']:
                    entities['victim_ips'].append(ip)

            # Generic IP capture for any remaining IPs
            for ip in re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', text):
                if ip not in seen_ips:
                    seen_ips.add(ip)
                    entities['ips'].append(ip)

            for m in re.finditer(
                r'(?:agent|host|system|device)\s+["\']?([A-Za-z0-9\-\.]+)["\']?',
                text, re.IGNORECASE
            ):
                name = m.group(1)
                if name.lower() not in seen_agents:
                    seen_agents.add(name.lower())
                    entities['agents'].append(name)

            for rule in re.findall(r'\brule\s+(?:id\s+)?(\d{4,6})\b', text, re.IGNORECASE):
                if rule not in seen_rules:
                    seen_rules.add(rule)
                    entities['rules'].append(rule)

        return entities

    # ──────────────────────────────────────────────────────────────────────────
    # Simple chain (single LLM call with pre-fetched context)
    # ──────────────────────────────────────────────────────────────────────────

    def _chat_simple(self, user_message, chat_history, entities, conversation_history):
        """Single LLM call with pre-fetched alert context. Returns (answer, evidence, tools)."""
        msg_lower = user_message.lower()
        is_investigation = any(
            kw in msg_lower
            for kw in ['investigate', 'analyze', 'correlate', 'pattern', 'timeline', 'summarize']
        )

        alert_context = self._query_alerts_context(user_message, conversation_history, entities)

        # Build IP role context string for follow-up queries so the LLM
        # doesn't confuse attacker IPs with victim/agent IPs.
        ip_role_context = self._build_ip_role_context(entities)

        # Alert text is attacker-influenced: sanitise it and mark it as data.
        data_block = wrap_untrusted(alert_context, source="wazuh_alert_context")

        enhanced = user_message
        if data_block:
            if is_investigation:
                enhanced = (
                    f"{data_block}\n\n"
                    f"{ip_role_context}"
                    "**INVESTIGATION REQUEST**: Analyze the alerts above and provide:\n"
                    "1. Summary (count, attack type, source, target, timeframe)\n"
                    "2. Kill-chain / attack pattern analysis\n"
                    "3. Risk assessment\n"
                    "4. Recommended actions\n\n"
                    f"User Question: {user_message}"
                )
            else:
                display_hint = (
                    "When listing these alerts, keep each alert's fields "
                    "(Rule ID, Alert ID, Device, IPs, timestamp, MITRE) as formatted.\n\n"
                    if any(k in msg_lower for k in ['show', 'list', 'critical', 'alerts'])
                    else ""
                )
                enhanced = f"{data_block}\n\n{ip_role_context}{display_hint}User Question: {user_message}"
        elif ip_role_context:
            enhanced = f"{ip_role_context}User Question: {user_message}"

        try:
            messages = self.prompt.format_messages(input=enhanced, chat_history=chat_history)
            response = self.llm.invoke(messages)
            return response.content, [alert_context, ip_role_context], []
        except Exception as e:
            raise Exception(f"LangChain error: {e}")

    def _build_ip_role_context(self, entities: dict) -> str:
        """
        Build a short context block describing known IP roles (attacker vs victim/endpoint)
        extracted from conversation history.  Injected before the user question so the
        LLM doesn't confuse source IPs with agent/destination IPs.
        """
        attacker_ips = entities.get('attacker_ips', [])
        victim_ips   = entities.get('victim_ips', [])
        if not attacker_ips and not victim_ips:
            return ""
        lines = ["**[Conversation IP Context]**"]
        if attacker_ips:
            lines.append(
                f"- ATTACKER / SOURCE IP(s) established in this conversation: "
                f"{', '.join(attacker_ips)} — these appear as `data.src_ip` in alerts, "
                f"NOT as `agent.ip`. They are the originator of attack traffic."
            )
        if victim_ips:
            lines.append(
                f"- VICTIM / ENDPOINT IP(s) established in this conversation: "
                f"{', '.join(victim_ips)} — these are Wazuh-monitored hosts (`agent.ip`). "
                f"They received the attack traffic."
            )
        lines.append(
            "When describing logon or connection events, always state the direction "
            "explicitly: FROM [source] TO [destination]. Never swap these roles.\n"
        )
        return "\n".join(lines) + "\n\n"

    # ──────────────────────────────────────────────────────────────────────────
    # Agent path (tool-calling loop via bind_tools)
    # ──────────────────────────────────────────────────────────────────────────

    def _get_llm_with_tools(self):
        """Lazily bind tools to LLM (bind_tools is the modern LangChain v1 approach)."""
        if self._llm_with_tools is None:
            self._llm_with_tools = self.llm.bind_tools(self._agent_tools)
        return self._llm_with_tools

    def _chat_agent(self, user_message, chat_history, entities):
        """
        Tool-calling agent loop.
        Calls the LLM, executes any requested tools, feeds results back,
        and iterates until the model stops requesting tools (max 4 rounds).
        """
        tools_by_name = {t.name: t for t in self._agent_tools}
        llm_with_tools = self._get_llm_with_tools()

        # Inject IP role context so agent doesn't confuse attacker vs victim IPs
        ip_role_context = self._build_ip_role_context(entities)
        effective_input = (
            f"{ip_role_context}{user_message}" if ip_role_context else user_message
        )

        # Build initial message list for this turn
        messages = self.agent_prompt.format_messages(
            input=effective_input,
            chat_history=chat_history,
        )

        evidence     = [ip_role_context]
        tools_called = []

        try:
            for _iteration in range(4):
                response = llm_with_tools.invoke(messages)
                messages.append(response)

                if not getattr(response, 'tool_calls', None):
                    # No more tool calls — return final answer (some models
                    # occasionally return an empty message: ask once more)
                    text = _message_text(response)
                    if not text.strip():
                        text = self._force_final_answer(messages)
                    return text, evidence, tools_called

                # Execute each requested tool and append ToolMessages
                for tc in response.tool_calls:
                    tool_name = tc.get('name', '')
                    tool_args = tc.get('args', {})
                    tool_id   = tc.get('id', tool_name)
                    tools_called.append((tool_name, tool_args))

                    if tool_name in tools_by_name:
                        try:
                            result = tools_by_name[tool_name].invoke(tool_args)
                        except Exception as exc:
                            result = f"Tool error: {exc}"
                    else:
                        result = f"Unknown tool: {tool_name}"

                    evidence.append(str(result))
                    # Tool output contains attacker-influenced alert text.
                    messages.append(
                        ToolMessage(
                            content=wrap_untrusted(str(result), source=f"tool:{tool_name}")
                                    or "(no data)",
                            tool_call_id=tool_id,
                        )
                    )

            # Tool budget used up — ask explicitly for the final answer.
            # (Without this instruction some models return an empty message.)
            return self._force_final_answer(messages), evidence, tools_called

        except Exception as e:
            # Graceful degradation: fall back to simple chain if agent fails
            print(f"Agent path error (falling back to simple chain): {e}")
            alert_context = self._query_alerts_context(user_message, None, entities)
            data_block = wrap_untrusted(alert_context, source="wazuh_alert_context")
            enhanced = f"{data_block}\n\nUser Question: {user_message}" if data_block else user_message
            messages_simple = self.prompt.format_messages(input=enhanced, chat_history=chat_history)
            response = self.llm.invoke(messages_simple)
            return response.content, evidence + [alert_context], tools_called + [('fallback_simple', {})]

    def _force_final_answer(self, messages):
        """Ask the model for its final answer from the tool results gathered so far."""
        messages.append(HumanMessage(content=(
            "Tool-call budget reached. Using only the tool results above, write your final "
            "answer to the analyst's question now. Do not call any more tools."
        )))
        final = self.llm.invoke(messages)
        text = _message_text(final)
        if not text.strip():
            text = ("I gathered alert data but could not produce a summary for this question. "
                    "Please rephrase it or narrow it down (e.g. a single IP, host or time window).")
        return text

    # ──────────────────────────────────────────────────────────────────────────
    # Agent tool definitions
    # ──────────────────────────────────────────────────────────────────────────

    def _build_agent_tools(self):
        """
        Build the list of StructuredTool objects for the agent.
        Closures capture `self` so tools have full access to the DB and vector store.
        """
        service = self  # capture for closures

        # ── 1. search_alerts ──────────────────────────────────────────────────
        @tool
        def search_alerts(query: str) -> str:
            """
            Search Wazuh security alerts from the database.
            Include any filters in the query string, for example:
              'critical alerts from last 24h'
              'alerts from agent WIN-WS01'
              'level 10+ last 7 days'
              'src_ip 192.168.1.1'
              'rule 86601'
              'lateral movement tactics'
            Returns formatted alert details.
            """
            from .models import WazuhAlert
            try:
                q = WazuhAlert.objects.all()
                ql = query.lower()
                now = timezone.now()

                # Time
                time_filter = _parse_time_from_text(ql, now)
                if time_filter:
                    q = q.filter(timestamp__gte=time_filter)

                # Severity
                sevs = _parse_severities(ql)
                if sevs:
                    q = q.filter(severity__in=sevs)

                lm = re.search(r'level\s+(\d+)', ql)
                if lm:
                    q = q.filter(rule_level__gte=int(lm.group(1)))

                # Agent / device — dynamic lookup against real DB names
                matched_agent = _match_agent_name(query)
                if matched_agent:
                    q = q.filter(
                        Q(agent_name__iexact=matched_agent) | Q(agent_name__icontains=matched_agent)
                    )
                else:
                    # Fallback: keyword-prefixed token (e.g. "agent DESKTOP-...")
                    am = re.search(r'(?:agent|host|device|system)\s+([A-Za-z0-9\-\.]+)', ql)
                    if am:
                        q = q.filter(
                            Q(agent_name__icontains=am.group(1)) | Q(agent_id=am.group(1))
                        )

                # IP
                ip_m = re.search(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', query)
                matched_ip      = None
                ip_is_agent_ip  = False
                ip_agent_name   = None
                if ip_m:
                    matched_ip = ip_m.group(0)
                    # Determine whether this IP is an agent IP or a log-payload IP
                    agent_row = (
                        WazuhAlert.objects
                        .filter(agent_ip=matched_ip)
                        .values('agent_name')
                        .first()
                    )
                    if agent_row:
                        ip_is_agent_ip = True
                        ip_agent_name  = agent_row['agent_name']
                    q = q.filter(Q(agent_ip=matched_ip) | Q(full_log__icontains=matched_ip))

                # Rule ID
                rm = re.search(r'rule\s+(?:id\s+)?(\d+)', ql)
                if rm:
                    q = q.filter(rule_id=rm.group(1))

                # MITRE tactic
                for tactic, normalised in TACTIC_ALIAS.items():
                    if tactic in ql:
                        q = q.filter(
                            Q(mitre_tactic__icontains=tactic) |
                            Q(rule_description__icontains=tactic)
                        )
                        break

                alerts = _rank_by_query_terms(q, query, limit=15)
                if not alerts:
                    return "No alerts found matching the criteria."

                now_ts = timezone.now()
                lines  = [f"Found {q.count()} alerts (showing up to 15):"]
                # Emit KQL hint when an IP was matched as an agent IP
                if matched_ip and ip_is_agent_ip:
                    lines.append(
                        f"[KQL NOTE] {matched_ip} is the IP of a Wazuh-monitored ENDPOINT "
                        f"(agent: {ip_agent_name}). "
                        f"Use `agent.ip: \"{matched_ip}\"` in Wazuh KQL — NOT `data.src_ip: \"{matched_ip}\"`."
                    )
                for i, a in enumerate(alerts, 1):
                    lines.append(_format_alert(a, index=i, now=now_ts))
                return "\n".join(lines)

            except Exception as exc:
                return f"search_alerts error: {exc}"

        # ── 2. get_statistics ─────────────────────────────────────────────────
        @tool
        def get_statistics(time_range: str = "24h") -> str:
            """
            Return alert count statistics.
            time_range examples: '1h', '24h', '7d', '30d', 'all'
            """
            from .models import WazuhAlert
            try:
                q   = WazuhAlert.objects.all()
                now = timezone.now()

                delta = _parse_time_range_string(time_range, now)
                if delta:
                    q = q.filter(timestamp__gte=now - delta)

                total    = q.count()
                sev_dist = {
                    s: q.filter(severity=s).count()
                    for s in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']
                }
                top_agents = list(
                    q.values('agent_name').annotate(c=Count('id')).order_by('-c')[:5]
                )
                top_rules = list(
                    q.values('rule_id', 'rule_description').annotate(c=Count('id')).order_by('-c')[:5]
                )

                lines = [f"=== Alert Statistics ({time_range}) ===",
                         f"Total: {total}"]
                for s, cnt in sev_dist.items():
                    if cnt:
                        lines.append(f"  {s}: {cnt}")
                lines.append("\nTop Agents:")
                for a in top_agents:
                    lines.append(f"  {a['agent_name']}: {a['c']}")
                lines.append("\nTop Rules:")
                for r in top_rules:
                    lines.append(f"  Rule {r['rule_id']} ({r['rule_description']}): {r['c']}")
                return "\n".join(lines)
            except Exception as exc:
                return f"get_statistics error: {exc}"

        # ── 3. detect_attack_patterns ─────────────────────────────────────────
        @tool
        def detect_attack_patterns(scope: str = "24h") -> str:
            """
            Detect multi-step attack patterns and kill-chain progressions.
            scope examples: '24h', '7d', 'agent=DESKTOP-xxx', 'ip=192.168.1.1'
            Analyses which source IPs have alerts spanning multiple MITRE ATT&CK stages.
            """
            from .models import WazuhAlert
            try:
                now   = timezone.now()
                sl    = scope.lower()
                q     = WazuhAlert.objects.all()

                # Time
                hours = 24
                hm = re.search(r'(\d+)h', sl)
                dm = re.search(r'(\d+)d', sl)
                if hm:
                    hours = int(hm.group(1))
                elif dm:
                    hours = int(dm.group(1)) * 24
                q = q.filter(timestamp__gte=now - timedelta(hours=hours))

                # Optional entity scope
                am = re.search(r'agent=([A-Za-z0-9\-\.]+)', sl)
                if am:
                    q = q.filter(agent_name__icontains=am.group(1))

                ip_m = re.search(r'ip=([0-9\.]+)', sl)
                if ip_m:
                    q = q.filter(
                        Q(agent_ip=ip_m.group(1)) | Q(full_log__icontains=ip_m.group(1))
                    )

                return service._analyse_kill_chain(q, hours)
            except Exception as exc:
                return f"detect_attack_patterns error: {exc}"

        # ── 4. build_attack_timeline ──────────────────────────────────────────
        @tool
        def build_attack_timeline(entity: str) -> str:
            """
            Build a chronological attack timeline for a specific entity.
            entity: an IP address, agent/device name, or rule ID.
            Example: '198.51.100.7', 'WIN-WS01', '86601'
            """
            from .models import WazuhAlert
            try:
                q   = WazuhAlert.objects.all()
                ent = entity.strip()

                is_agent_ip = False
                agent_name_for_ip = None

                if re.match(r'^(?:\d{1,3}\.){3}\d{1,3}$', ent):
                    # Check if this IP belongs to a known Wazuh agent
                    agent_match = (
                        WazuhAlert.objects
                        .filter(agent_ip=ent)
                        .values('agent_name')
                        .first()
                    )
                    if agent_match:
                        is_agent_ip = True
                        agent_name_for_ip = agent_match['agent_name']
                    q = q.filter(Q(agent_ip=ent) | Q(full_log__icontains=ent))
                elif re.match(r'^\d{4,6}$', ent):
                    # Rule ID
                    q = q.filter(rule_id=ent)
                else:
                    # Agent / device name
                    q = q.filter(Q(agent_name__icontains=ent) | Q(agent_id__icontains=ent))

                alerts = q.order_by('timestamp')[:50]
                if not alerts.exists():
                    return f"No alerts found for entity: {entity}"

                now  = timezone.now()
                first = alerts[0].timestamp
                last  = alerts[len(alerts)-1].timestamp
                span  = last - first

                lines = [
                    f"=== Attack Timeline: {entity} ===",
                ]
                # Emit KQL hint so the LLM always picks the correct field
                if is_agent_ip:
                    lines.append(
                        f"[KQL NOTE] {ent} is the IP of a Wazuh-monitored ENDPOINT "
                        f"(agent: {agent_name_for_ip}). "
                        f"Use `agent.ip: \"{ent}\"` in Wazuh KQL — NOT `data.src_ip: \"{ent}\"`."
                    )
                lines += [
                    f"Total events : {q.count()} (showing first 50)",
                    f"First event  : {first.strftime('%Y-%m-%d %H:%M:%S')}",
                    f"Last event   : {last.strftime('%Y-%m-%d %H:%M:%S')}",
                    f"Time span    : {_format_timedelta(span)}",
                    "",
                ]

                # Group by 5-minute buckets
                buckets = defaultdict(list)
                for a in alerts:
                    bucket = a.timestamp.replace(second=0, microsecond=0)
                    bucket = bucket.replace(minute=(bucket.minute // 5) * 5)
                    buckets[bucket].append(a)

                for bucket_time in sorted(buckets.keys()):
                    lines.append(f"[{bucket_time.strftime('%H:%M')}]")
                    for a in buckets[bucket_time]:
                        tactic_str = ""
                        if a.mitre_tactic:
                            t = a.mitre_tactic if isinstance(a.mitre_tactic, list) else [a.mitre_tactic]
                            tactic_str = f"  [{', '.join(t)}]"
                        lines.append(
                            f"  [{a.severity}] Rule {a.rule_id}: {a.rule_description}"
                            f"{tactic_str} — {a.agent_name}"
                        )

                return "\n".join(lines)
            except Exception as exc:
                return f"build_attack_timeline error: {exc}"

        # ── 5. correlate_entity ───────────────────────────────────────────────
        @tool
        def correlate_entity(entity: str) -> str:
            """
            Correlate all alerts related to a single entity: IP address, agent name, or rule ID.
            Returns grouped analysis: severity breakdown, rule breakdown, tactic breakdown,
            and related entities (other IPs / agents seen alongside this entity).
            """
            from .models import WazuhAlert
            try:
                q   = WazuhAlert.objects.all()
                ent = entity.strip()

                # Track whether this IP resolved as an agent IP so we can
                # tell the LLM which KQL field to use later.
                is_agent_ip   = False
                agent_name_for_ip = None

                if re.match(r'^(?:\d{1,3}\.){3}\d{1,3}$', ent):
                    # Check if this IP belongs to a known Wazuh agent
                    agent_match = (
                        WazuhAlert.objects
                        .filter(agent_ip=ent)
                        .values('agent_name')
                        .first()
                    )
                    if agent_match:
                        is_agent_ip = True
                        agent_name_for_ip = agent_match['agent_name']
                    q = q.filter(Q(agent_ip=ent) | Q(full_log__icontains=ent))
                    entity_type = "IP"
                elif re.match(r'^\d{4,6}$', ent):
                    q = q.filter(rule_id=ent)
                    entity_type = "Rule"
                else:
                    q = q.filter(Q(agent_name__icontains=ent) | Q(agent_id__icontains=ent))
                    entity_type = "Agent"

                total = q.count()
                if total == 0:
                    return f"No alerts found for {entity_type}: {entity}"

                sev = {s: q.filter(severity=s).count() for s in ['CRITICAL','HIGH','MEDIUM','LOW']}
                top_rules = list(
                    q.values('rule_id','rule_description').annotate(c=Count('id')).order_by('-c')[:8]
                )
                tactics_raw = list(
                    q.exclude(mitre_tactic__isnull=True)
                     .values('mitre_tactic').annotate(c=Count('id')).order_by('-c')[:8]
                )

                first_ts = q.order_by('timestamp').first()
                last_ts  = q.order_by('-timestamp').first()

                lines = [
                    f"=== Correlation Report: {entity_type} '{entity}' ===",
                ]

                # Emit KQL hint so the LLM always picks the correct field
                if is_agent_ip:
                    lines.append(
                        f"[KQL NOTE] {ent} is the IP of a Wazuh-monitored ENDPOINT "
                        f"(agent: {agent_name_for_ip}). "
                        f"Use `agent.ip: \"{ent}\"` in Wazuh KQL — NOT `data.src_ip: \"{ent}\"`."
                    )
                elif entity_type == "IP":
                    lines.append(
                        f"[KQL NOTE] {ent} was found only in log payloads (not as an agent IP). "
                        f"Use `data.src_ip: \"{ent}\"` or `data.dest_ip: \"{ent}\"` as appropriate."
                    )

                lines += [
                    f"Total Alerts : {total}",
                    f"First Seen   : {first_ts.timestamp.strftime('%Y-%m-%d %H:%M:%S') if first_ts else 'N/A'}",
                    f"Last Seen    : {last_ts.timestamp.strftime('%Y-%m-%d %H:%M:%S') if last_ts else 'N/A'}",
                    "",
                    "Severity Breakdown:",
                ]
                for s, c in sev.items():
                    if c:
                        lines.append(f"  {s}: {c}")
                lines.append("\nTop Rules Triggered:")
                for r in top_rules:
                    lines.append(f"  Rule {r['rule_id']}: {r['rule_description']} ({r['c']} times)")
                if tactics_raw:
                    lines.append("\nMITRE Tactics Observed:")
                    for t in tactics_raw:
                        lines.append(f"  {t['mitre_tactic']}: {t['c']}")

                # Related entities (other agents seen in same time window)
                if entity_type == "IP" and first_ts and last_ts:
                    related = (
                        WazuhAlert.objects
                        .filter(timestamp__range=(first_ts.timestamp, last_ts.timestamp))
                        .exclude(Q(agent_ip=ent) | Q(full_log__icontains=ent))
                        .values('agent_name').annotate(c=Count('id')).order_by('-c')[:5]
                    )
                    if related:
                        lines.append("\nOther Agents Active in Same Window:")
                        for r in related:
                            lines.append(f"  {r['agent_name']}: {r['c']} alerts")

                return "\n".join(lines)
            except Exception as exc:
                return f"correlate_entity error: {exc}"

        # ── 6. semantic_search ─────────────────────────────────────────────────
        @tool
        def semantic_search(description: str) -> str:
            """
            Find alerts semantically similar to a natural-language description.
            Useful when exact keywords might not match database fields.
            Examples: 'brute force login attempt', 'suspicious PowerShell execution',
                      'network scan activity', 'data exfiltration attempt'
            """
            try:
                results = service.semantic_search_alerts(description, k=8)
                if not results:
                    return (
                        "No semantically similar alerts found. "
                        "Vector store may be empty — run: "
                        "python manage.py index_alerts_vectorstore"
                    )
                lines = [f"Semantic search results for: '{description}'"]
                for i, meta in enumerate(results, 1):
                    lines.append(
                        f"\n{i}. [{meta.get('severity','?')}] {meta.get('rule_description','?')}"
                        f"\n   Agent: {meta.get('agent_name','?')} | Rule: {meta.get('rule_id','?')}"
                        f"\n   Time: {meta.get('timestamp','?')}"
                    )
                return "\n".join(lines)
            except Exception as exc:
                return f"semantic_search error: {exc}"

        # ── 7. correlate_graph ─────────────────────────────────────────────────
        @tool
        def correlate_graph(scope: str = "24h") -> str:
            """
            Entity-graph correlation: group alerts into incidents by linking alerts
            that share attacker IPs, C2/exfiltration destinations, user accounts or
            process images (host-only alerts without IPs are grouped per host).
            Each incident lists hosts, attacker IPs, users, processes and the
            ATT&CK kill-chain progression.
            scope examples: '24h', '6h', '7d', 'agent=WIN-WS01', 'ip=203.0.113.50'
            """
            from .models import WazuhAlert
            try:
                now = timezone.now()
                sl  = scope.lower()
                hours = 24
                hm = re.search(r'(\d+)\s*h', sl)
                dm = re.search(r'(\d+)\s*d', sl)
                if hm:
                    hours = int(hm.group(1))
                elif dm:
                    hours = int(dm.group(1)) * 24
                q = WazuhAlert.objects.filter(timestamp__gte=now - timedelta(hours=hours))
                am = re.search(r'agent=([A-Za-z0-9\-\._]+)', scope)
                if am:
                    q = q.filter(agent_name__icontains=am.group(1))
                ip_m = re.search(r'ip=([0-9\.]+)', sl)
                if ip_m:
                    q = q.filter(Q(agent_ip=ip_m.group(1)) | Q(full_log__icontains=ip_m.group(1)))
                alerts = list(q.order_by('-timestamp')[:2000])
                if not alerts:
                    return f"No alerts found in scope '{scope}'."
                incidents = correlate_alerts_graph(alerts)
                return format_incidents(incidents, limit=8)
            except Exception as exc:
                return f"correlate_graph error: {exc}"

        return [
            search_alerts,
            get_statistics,
            detect_attack_patterns,
            build_attack_timeline,
            correlate_entity,
            semantic_search,
            correlate_graph,
        ]

    # ──────────────────────────────────────────────────────────────────────────
    # Kill-chain analysis  (used by detect_attack_patterns tool)
    # ──────────────────────────────────────────────────────────────────────────

    def _analyse_kill_chain(self, alerts_qs, hours):
        """
        Group alerts by source IP, map each alert's MITRE tactics to a kill-chain
        stage, and identify IPs whose alerts span 2+ distinct stages — indicative
        of a multi-step attack.
        """
        now    = timezone.now()
        alerts = list(alerts_qs.order_by('timestamp')[:200])

        if not alerts:
            return f"No alerts found in the last {hours} hours."

        # Map source IP → set of kill-chain stages + list of alerts
        ip_stages  = defaultdict(set)
        ip_alerts  = defaultdict(list)
        no_ip_count = 0

        for a in alerts:
            src_ip = _extract_src_ip(a)
            if src_ip == "N/A":
                no_ip_count += 1
                continue

            tactics = a.mitre_tactic if isinstance(a.mitre_tactic, list) else (
                [a.mitre_tactic] if a.mitre_tactic else []
            )
            for tactic in tactics:
                stage = TACTIC_ALIAS.get(tactic.lower().strip())
                if stage:
                    ip_stages[src_ip].add(stage)

            ip_alerts[src_ip].append(a)

        lines = [
            f"=== Kill-Chain Analysis (last {hours}h) ===",
            f"Total alerts analysed : {len(alerts)}",
            f"Unique source IPs     : {len(ip_alerts)}",
            "",
        ]

        # Find multi-stage attackers
        multi_stage = {
            ip: stages for ip, stages in ip_stages.items() if len(stages) >= 2
        }

        if not multi_stage:
            lines.append("No multi-stage attack patterns detected in this window.")
            lines.append("\nSingle-stage activity summary:")
            for ip, stage_set in sorted(ip_stages.items(), key=lambda x: -len(ip_alerts[x[0]]))[:5]:
                lines.append(f"  {ip}: {len(ip_alerts[ip])} alerts — {', '.join(stage_set)}")
        else:
            lines.append(f"⚠ Multi-stage attacks detected from {len(multi_stage)} source IP(s):\n")
            # Sort by number of stages (most advanced first)
            for ip, stages in sorted(multi_stage.items(), key=lambda x: -len(x[1])):
                ordered = [s for s in KILL_CHAIN_STAGES if s in stages]
                first_a = ip_alerts[ip][0]
                last_a  = ip_alerts[ip][-1]
                span    = last_a.timestamp - first_a.timestamp
                targets = {a.agent_name for a in ip_alerts[ip]}

                lines.append(f"Source IP : {ip}")
                lines.append(f"  Alerts  : {len(ip_alerts[ip])}")
                lines.append(f"  Targets : {', '.join(targets)}")
                lines.append(f"  Timespan: {_format_timedelta(span)} "
                             f"({first_a.timestamp.strftime('%H:%M:%S')} → "
                             f"{last_a.timestamp.strftime('%H:%M:%S')})")
                lines.append(f"  Kill-chain progression:")
                for stage in ordered:
                    indicator = "✓"
                    lines.append(f"    {indicator} {stage}")
                remaining = [s for s in KILL_CHAIN_STAGES
                             if s not in stages and KILL_CHAIN_STAGES.index(s) > KILL_CHAIN_STAGES.index(ordered[-1])]
                if remaining:
                    lines.append(f"  Likely next stages: {', '.join(remaining[:3])}")
                lines.append("")

        return "\n".join(lines)

    # ──────────────────────────────────────────────────────────────────────────
    # Alert context (simple-chain path)
    # ──────────────────────────────────────────────────────────────────────────

    def _query_alerts_context(self, user_message, conversation_history=None, entities=None):
        """
        Hybrid retrieval:
          1. DB keyword/filter search (primary)
          2. Chroma semantic search to supplement if DB returns < 3 results
        Returns a formatted context string to inject into the prompt.
        """
        from .models import WazuhAlert

        alert_keywords = [
            'alert', 'alerts', 'wazuh', 'security event', 'incident',
            'critical', 'high severity', 'attack', 'threat', 'show', 'list',
            'level', 'severity', 'rdp', 'port', 'network', 'activity',
            'when', 'where', 'what', 'how many', 'count', 'find', 'search',
            'query', 'database', 'recent', 'latest', 'last', 'today',
            'yesterday', 'this week', 'occurred', 'happen', 'event',
            'lateral movement', 'privilege escalation', 'defense evasion',
            'execution', 'persistence', 'credential access', 'discovery',
            'collection', 'exfiltration', 'command and control', 'impact',
        ]

        msg_lower = user_message.lower()
        if entities is None:
            entities = {}

        # Fix 2: if the conversation has already established a specific entity
        # (agent name, IP, or rule ID from the last 5 messages), always re-query
        # the database with that entity — even when the current follow-up message
        # does not contain alert keywords.  This makes follow-ups like "is this
        # device under threat?" fetch fresh data instead of reasoning from stale
        # chat history only.
        has_context_entity = bool(
            entities.get('ips') or entities.get('agents') or entities.get('rules')
        )

        is_alert_query = (
            has_context_entity or
            any(kw in msg_lower for kw in alert_keywords) or
            ('?' in user_message and len(user_message.split()) < 15)
        )
        if not is_alert_query:
            return ""

        try:
            context_parts = []
            q    = WazuhAlert.objects.all()
            now  = timezone.now()

            # ── Time filter ──────────────────────────────────────────────────
            time_filter = _parse_time_from_text(msg_lower, now)
            if time_filter:
                q = q.filter(timestamp__gte=time_filter)

            # ── Severity filter ──────────────────────────────────────────────
            severity_filters = []
            lm = re.search(r'level\s+(\d+)(?:\s+(?:or\s+)?(?:above|higher|greater|\+))?', msg_lower)
            if lm:
                q = q.filter(rule_level__gte=int(lm.group(1)))
                severity_filters.append(f"Level {lm.group(1)}+")
            sevs = _parse_severities(msg_lower)
            if sevs:
                severity_filters.extend(sevs)
                q = q.filter(severity__in=sevs)

            # ── Agent filter — dynamic lookup against real DB names ──────────
            agent_applied = False
            matched_agent = _match_agent_name(user_message)
            if matched_agent:
                q = q.filter(
                    Q(agent_name__iexact=matched_agent) | Q(agent_name__icontains=matched_agent)
                )
                agent_applied = True
            else:
                # Fallback: keyword-prefixed token (e.g. "agent DESKTOP-...")
                am = re.search(r'(?:agent|host|system|device)\s+["\']?([A-Za-z0-9\-\.]+)["\']?',
                               msg_lower, re.IGNORECASE)
                if am:
                    q = q.filter(Q(agent_name__icontains=am.group(1)) | Q(agent_id=am.group(1)))
                    agent_applied = True
                elif entities.get('agents') and not any(
                    word in msg_lower for word in ['all', 'any', 'other', 'different']
                ):
                    q = q.filter(
                        Q(agent_name__icontains=entities['agents'][0]) |
                        Q(agent_id=entities['agents'][0])
                    )
                    agent_applied = True

            # ── Rule filter ──────────────────────────────────────────────────
            rm = re.search(r'rule\s+(?:id\s+)?(\d+)', msg_lower)
            if rm:
                q = q.filter(rule_id=rm.group(1))
            elif entities.get('rules') and not agent_applied and not any(
                word in msg_lower for word in ['all', 'any', 'other', 'different']
            ):
                # Fix 2: apply rule ID from conversation context on follow-up
                q = q.filter(rule_id=entities['rules'][0])

            # ── IP filter ────────────────────────────────────────────────────
            ip_m = re.search(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', user_message)
            queried_ip      = None
            queried_ip_role = None  # 'attacker' | 'victim' | None
            if ip_m:
                queried_ip = ip_m.group(0)
                q = q.filter(Q(agent_ip=queried_ip) | Q(full_log__icontains=queried_ip))
                if queried_ip in entities.get('attacker_ips', []):
                    queried_ip_role = 'attacker'
                elif queried_ip in entities.get('victim_ips', []):
                    queried_ip_role = 'victim'
            elif entities.get('ips') and not agent_applied and not any(
                word in msg_lower for word in ['all', 'any', 'other', 'different']
            ):
                # For follow-up questions, prefer the attacker IP if the question
                # uses "from this ip" phrasing — otherwise use first known IP.
                is_from_query = any(
                    phrase in msg_lower
                    for phrase in ['from this ip', 'from ip', 'from that ip', 'login attempt', 'logon attempt']
                )
                if is_from_query and entities.get('attacker_ips'):
                    queried_ip = entities['attacker_ips'][0]
                    queried_ip_role = 'attacker'
                else:
                    queried_ip = entities['ips'][0]
                    if queried_ip in entities.get('attacker_ips', []):
                        queried_ip_role = 'attacker'
                    elif queried_ip in entities.get('victim_ips', []):
                        queried_ip_role = 'victim'
                q = q.filter(Q(agent_ip=queried_ip) | Q(full_log__icontains=queried_ip))

            # ── MITRE tactic filter ──────────────────────────────────────────
            for tactic, normalised in TACTIC_ALIAS.items():
                if tactic in msg_lower:
                    q = q.filter(
                        Q(rule_description__icontains=tactic) |
                        Q(mitre_tactic__icontains=tactic) |
                        Q(mitre_technique__icontains=tactic) |
                        Q(full_log__icontains=tactic)
                    )
                    break

            # ── Count queries ────────────────────────────────────────────────
            if any(kw in msg_lower for kw in ['how many', 'count', 'number of']):
                total = q.count()
                sev   = {s: q.filter(severity=s).count() for s in ['CRITICAL','HIGH','MEDIUM','LOW']}
                td    = f" since {time_filter.strftime('%Y-%m-%d %H:%M')}" if time_filter else ""
                context_parts.append(f"\n=== Alert Statistics{td} ===")
                context_parts.append(f"**Total Alerts:** {total}")
                for s, c in sev.items():
                    if c:
                        context_parts.append(f"**{s}:** {c}")
                return "\n".join(context_parts) + "\n"

            # ── Default time window if no explicit filters ────────────────────
            if not time_filter and not severity_filters and not agent_applied and not rm and not queried_ip:
                time_filter = now - timedelta(days=1)
                q = q.filter(timestamp__gte=time_filter)

            is_correlation = any(
                w in msg_lower for w in [
                    'correlate', 'correlation', 'related', 'pattern', 'investigate', 'analyze',
                    'under threat', 'under attack', 'multi stage', 'been attacked',
                    'any threats', 'related alerts', 'suspicious activity',
                ]
            )
            limit   = 50 if is_correlation else 10
            alerts  = _rank_by_query_terms(q, user_message, limit=limit)

            if not alerts:
                # ── Semantic fallback ─────────────────────────────────────────
                semantic_results = service_ref_semantic(self, user_message)
                if semantic_results:
                    context_parts.append("\n=== Semantically Similar Alerts (vector search) ===")
                    context_parts.append(
                        "_(No exact matches found; showing semantically similar alerts from vector store)_\n"
                    )
                    for i, meta in enumerate(semantic_results, 1):
                        context_parts.append(
                            f"\n**Alert {i}:**\n"
                            f"[{meta.get('severity','?')}] {meta.get('rule_description','?')}\n"
                            f"- Agent: {meta.get('agent_name','?')} | Rule: {meta.get('rule_id','?')}\n"
                            f"- Time: {meta.get('timestamp','?')}"
                        )
                else:
                    context_parts.append("\n=== No Alerts Found ===")
                    context_parts.append("No alerts match your criteria.")
                return "\n".join(context_parts) + "\n"

            # Emit IP role note when we queried by an attacker IP so the LLM
            # understands the alert "Source IP" vs "Device" distinction.
            if queried_ip and queried_ip_role == 'attacker':
                context_parts.append(
                    f"\n> **NOTE**: The IP `{queried_ip}` is an **ATTACKER / SOURCE IP** "
                    f"(appears in `data.src_ip` of log payloads, NOT as `agent.ip`). "
                    f"The alerts below were generated by the VICTIM endpoints that observed "
                    f"traffic FROM this IP. When describing logon or connection events, always "
                    f"say: '[Event type] FROM {queried_ip} TO [victim host]'. "
                    f"Do NOT identify the victim host (Device field) as the initiator."
                )
            elif queried_ip and queried_ip_role == 'victim':
                context_parts.append(
                    f"\n> **NOTE**: The IP `{queried_ip}` is a **VICTIM / ENDPOINT IP** "
                    f"(Wazuh `agent.ip`). The alerts below are from this monitored host."
                )

            if is_correlation:
                correlations = self._correlate_alerts(alerts)
                context_parts.append(f"\n=== CORRELATION ANALYSIS ({q.count()} alerts) ===")
                if correlations['by_src_ip']:
                    context_parts.append("\n**By Source IP:**")
                    for src_ip, ca in list(correlations['by_src_ip'].items())[:5]:
                        context_parts.append(f"- {src_ip}: {len(ca)} alerts")
                if correlations['by_dst_ip']:
                    context_parts.append("\n**By Destination IP:**")
                    for dst_ip, ca in list(correlations['by_dst_ip'].items())[:5]:
                        context_parts.append(f"- {dst_ip}: {len(ca)} alerts")
                if correlations['by_src_dst_pair']:
                    context_parts.append("\n**By Source→Destination Pairs:**")
                    for pair, ca in list(correlations['by_src_dst_pair'].items())[:5]:
                        context_parts.append(f"- {pair}: {len(ca)} alerts")
                if correlations['by_time_window']:
                    context_parts.append("\n**Peak 5-Minute Windows:**")
                    for window, ca in list(correlations['by_time_window'].items())[:3]:
                        context_parts.append(f"- {window}: {len(ca)} alerts")
                context_parts.append("\n**Sample Alerts (first 10):**")
                alerts = alerts[:10]
            else:
                header_parts = ["Recent"]
                if severity_filters:
                    header_parts.append("/".join(severity_filters))
                header_parts.append("Alerts")
                if time_filter:
                    diff = now - time_filter
                    if diff <= timedelta(hours=1):
                        header_parts.append("(Last Hour)")
                    elif diff <= timedelta(days=1):
                        header_parts.append("(Last 24 Hours)")
                    else:
                        header_parts.append(f"(Since {time_filter.strftime('%Y-%m-%d %H:%M')})")
                context_parts.append(f"\n=== {' '.join(header_parts)} ===")
                context_parts.append(f"Found {q.count()} alert(s):")

            for i, alert in enumerate(alerts, 1):
                context_parts.append(_format_alert(alert, index=i, now=now))

            # ── Semantic supplement if DB results are sparse ─────────────────
            db_count = len(list(alerts))
            if db_count < 3:
                sem = service_ref_semantic(self, user_message, k=5)
                db_ids = {a.alert_id for a in alerts}
                new_sem = [m for m in sem if m.get('alert_id') not in db_ids]
                if new_sem:
                    context_parts.append(
                        f"\n_(Also showing {len(new_sem)} semantically similar alert(s) "
                        "from vector store to supplement sparse DB results)_"
                    )
                    for i, meta in enumerate(new_sem, 1):
                        context_parts.append(
                            f"\n**Semantic Match {i}:**\n"
                            f"[{meta.get('severity','?')}] {meta.get('rule_description','?')}\n"
                            f"- Agent: {meta.get('agent_name','?')} | Rule: {meta.get('rule_id','?')}\n"
                            f"- Time: {meta.get('timestamp','?')}"
                        )

            if q.count() > 10:
                context_parts.append(f"_(Showing first 10 of {q.count()} alerts)_")

            return "\n".join(context_parts) + "\n"

        except Exception as e:
            print(f"Error querying alerts: {e}")
        return ""

    # ──────────────────────────────────────────────────────────────────────────
    # Enhanced correlation (simple-chain path)
    # ──────────────────────────────────────────────────────────────────────────

    def _correlate_alerts(self, alerts):
        """
        Group alerts by src IP, dst IP, rule ID, src→dst pair,
        and 5-minute time windows for richer correlation.
        """
        result = {
            'by_src_ip':      defaultdict(list),
            'by_dst_ip':      defaultdict(list),
            'by_rule':        defaultdict(list),
            'by_src_dst_pair':defaultdict(list),
            'by_time_window': defaultdict(list),
        }

        for alert in alerts:
            data    = alert.raw_data.get('data', {}) if isinstance(alert.raw_data, dict) else {}
            src_ip  = data.get('src_ip',  data.get('srcip',  'N/A'))
            dst_ip  = data.get('dest_ip', data.get('dst_ip', data.get('dstip', 'N/A')))

            if src_ip  != 'N/A':
                result['by_src_ip'][src_ip].append(alert)
            if dst_ip  != 'N/A':
                result['by_dst_ip'][dst_ip].append(alert)

            result['by_rule'][alert.rule_id].append(alert)

            if src_ip != 'N/A' and dst_ip != 'N/A':
                result['by_src_dst_pair'][f"{src_ip} → {dst_ip}"].append(alert)

            # 5-minute bucket
            bucket = alert.timestamp.replace(second=0, microsecond=0)
            bucket = bucket.replace(minute=(bucket.minute // 5) * 5)
            result['by_time_window'][bucket.strftime('%Y-%m-%d %H:%M')].append(alert)

        # Sort time-window dict by count descending
        result['by_time_window'] = dict(
            sorted(result['by_time_window'].items(), key=lambda x: -len(x[1]))
        )
        return result

    # ──────────────────────────────────────────────────────────────────────────
    # Helpers
    # ──────────────────────────────────────────────────────────────────────────

    def _build_chat_history(self, conversation_history):
        history = []
        if not conversation_history:
            return history
        for msg in conversation_history[-10:]:
            if msg.get('type') == 'user':
                history.append(HumanMessage(content=msg.get('text', '')))
            else:
                history.append(AIMessage(content=msg.get('text', '')))
        return history

    # kept for backward compatibility (called from views.py analyze_alert)
    def _create_tools(self):
        return self._agent_tools


# ──────────────────────────────────────────────────────────────────────────────
# Module-level helpers
# ──────────────────────────────────────────────────────────────────────────────

def _message_text(message) -> str:
    """Text of an LLM message; handles providers that return content parts."""
    content = getattr(message, 'content', '') or ''
    if isinstance(content, list):
        content = "".join(
            part.get('text', '') if isinstance(part, dict) else str(part) for part in content
        )
    return str(content)


_SEVERITY_WORDS = (('critical', 'CRITICAL'), ('high', 'HIGH'), ('medium', 'MEDIUM'), ('low', 'LOW'))


def _parse_severities(text_lower: str) -> list:
    """All severities named in a question: 'high and critical' -> ['CRITICAL', 'HIGH']."""
    return [label for word, label in _SEVERITY_WORDS
            if re.search(r'\b' + word + r'\b', text_lower)]


def service_ref_semantic(service_instance, query, k=8):
    """Thin wrapper so closures inside _query_alerts_context can call semantic search."""
    return service_instance.semantic_search_alerts(query, k=k)


_QUERY_STOPWORDS = {
    'alert', 'alerts', 'show', 'list', 'find', 'give', 'from', 'with', 'that', 'this', 'what',
    'which', 'when', 'where', 'were', 'there', 'their', 'about', 'involving', 'investigate',
    'analyze', 'analyse', 'analysis', 'agent', 'host', 'device', 'system', 'last', 'past',
    'hour', 'hours', 'days', 'week', 'today', 'yesterday', 'minutes', 'recent', 'latest', 'ago',
    'critical', 'high', 'medium', 'level', 'severity', 'and', 'the', 'any', 'all', 'have',
    'has', 'been', 'into', 'over', 'summarise', 'summarize', 'threats', 'threat', 'is', 'it',
    'a', 'an', 'of', 'on', 'in', 'to', 'for', 'me', 'please', 'false', 'positive', 'malicious',
}


def _query_terms(text: str) -> list:
    """Content words of a question (process names, phrases) used to rank alerts."""
    text = (text or '').lower()
    text = re.sub(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', ' ', text)          # IPs are filtered elsewhere
    tokens = re.findall(r'[a-z0-9][a-z0-9_.\-]*[a-z0-9]', text)
    terms = []
    for tok in tokens:
        if tok in _QUERY_STOPWORDS or tok.isdigit() or len(tok) < 4:
            continue
        if tok not in terms:
            terms.append(tok)
    return terms


def _rank_by_query_terms(qs, text: str, limit: int = 15, pool: int = 500) -> list:
    """
    Newest-first, but alerts whose description/log contain the question's
    content words (e.g. "chrome.exe", "injection") come first. Without this,
    a specific older alert is hidden behind newer unrelated alerts on the
    same host.
    """
    candidates = list(qs.order_by('-timestamp')[:pool])
    terms = _query_terms(text)
    # Ignore words that are part of a host name in the question (agent filter handles those)
    hosts = {a.agent_name.lower() for a in candidates if a.agent_name}
    terms = [t for t in terms if not any(t in h for h in hosts)]
    if not terms:
        return candidates[:limit]

    def score(a):
        hay = f"{a.rule_description or ''} {a.full_log or ''}".lower()
        return sum(1 for t in terms if t in hay)

    ranked = sorted(candidates, key=lambda a: (-score(a), -a.timestamp.timestamp()))
    return ranked[:limit]


def _parse_time_from_text(text_lower, now):
    """Extract a datetime cutoff from natural-language time references."""
    if 'last hour' in text_lower or 'past hour' in text_lower:
        return now - timedelta(hours=1)
    if 'last 24 hours' in text_lower or 'past day' in text_lower:
        return now - timedelta(days=1)
    if 'today' in text_lower:
        return timezone.make_aware(
            datetime.combine(now.date(), datetime.min.time())
        )
    if 'yesterday' in text_lower:
        yesterday = now.date() - timedelta(days=1)
        return timezone.make_aware(datetime.combine(yesterday, datetime.min.time()))
    if 'last week' in text_lower or 'past week' in text_lower:
        return now - timedelta(weeks=1)
    if 'last 30 minutes' in text_lower or 'past 30 minutes' in text_lower:
        return now - timedelta(minutes=30)

    m = re.search(r'last\s+(\d+)\s+hour', text_lower)
    if m:
        return now - timedelta(hours=int(m.group(1)))

    m = re.search(r'last\s+(\d+)\s+day', text_lower)
    if m:
        return now - timedelta(days=int(m.group(1)))

    m = re.search(r'last\s+(\d+)\s+week', text_lower)
    if m:
        return now - timedelta(weeks=int(m.group(1)))

    return None


def _parse_time_range_string(time_range, now):
    """Parse '1h', '24h', '7d', '30d' into a timedelta (or None for 'all')."""
    tr = time_range.lower().strip()
    if tr == 'all':
        return None
    m = re.match(r'^(\d+)h$', tr)
    if m:
        return timedelta(hours=int(m.group(1)))
    m = re.match(r'^(\d+)d$', tr)
    if m:
        return timedelta(days=int(m.group(1)))
    m = re.match(r'^(\d+)w$', tr)
    if m:
        return timedelta(weeks=int(m.group(1)))
    # Default: 24h
    return timedelta(days=1)


def _extract_src_ip(alert):
    """Extract source IP from a WazuhAlert, with multiple field fallbacks."""
    try:
        if alert.raw_data and isinstance(alert.raw_data, dict):
            data = alert.raw_data.get('data', {})
            if isinstance(data, dict):
                for key in ('src_ip', 'srcip', 'sourceip'):
                    if data.get(key):
                        return data[key]
                win = data.get('win', {})
                if isinstance(win, dict):
                    ev = win.get('eventdata', {})
                    if isinstance(ev, dict) and ev.get('ipAddress'):
                        return ev['ipAddress']
        if alert.agent_ip:
            return alert.agent_ip
    except Exception:
        pass
    return "N/A"


def _format_timedelta(td):
    """Human-readable timedelta: '2h 15m 30s'."""
    total_seconds = int(td.total_seconds())
    if total_seconds < 0:
        return "0s"
    h, rem = divmod(total_seconds, 3600)
    m, s   = divmod(rem, 60)
    parts  = []
    if h:
        parts.append(f"{h}h")
    if m:
        parts.append(f"{m}m")
    if s or not parts:
        parts.append(f"{s}s")
    return " ".join(parts)


# ──────────────────────────────────────────────────────────────────────────────
# Module-level helpers
# ──────────────────────────────────────────────────────────────────────────────

def create_langchain_service(
    openrouter_api_key,
    model_name="openai/gpt-4o",
    site_url="http://localhost:8000",
    site_title="SOC Assistant",
):
    """
    Factory function — create a ``LangChainSOCService`` from explicit
    credentials.  Use this for per-organisation / per-request instances
    in a multi-tenant deployment instead of the global singleton.

    Parameters
    ----------
    openrouter_api_key : str
        The organisation's OpenRouter API key (required).
    model_name : str
        LLM model slug to use (default ``openai/gpt-4o``).
    site_url : str
        ``HTTP-Referer`` header value forwarded to OpenRouter.
    site_title : str
        ``X-Title`` header value forwarded to OpenRouter.
    """
    return LangChainSOCService(
        openrouter_api_key=openrouter_api_key,
        model_name=model_name,
        site_url=site_url,
        site_title=site_title,
    )


# Singleton — convenience accessor for the single-tenant / dev setup.
# In a multi-tenant deployment prefer ``create_langchain_service()`` or
# pass an instance constructed from the organisation's stored credentials.
_langchain_service = None


def get_langchain_service():
    """
    Return the module-level singleton ``LangChainSOCService``, creating it on
    first call using Django settings.  Suitable for single-tenant deployments
    and the background vector-indexer thread in ``chat/apps.py``.
    """
    global _langchain_service
    if _langchain_service is None:
        _langchain_service = LangChainSOCService()
    return _langchain_service
