"""
Entity-graph correlation: turn many alerts into a few explained incidents.

The kill-chain tool groups alerts by source IP only. Real intrusions span
hosts, users and processes, and many host alerts (process injection, new
services, file encryption) carry no IP at all. This module builds a graph:

    alert ── pivot entity ── alert

Pivot entities are the things an attacker carries from one step to the next:
  * external / attacker IPs (source IPs, and destination IPs that are not a
    monitored agent — e.g. a C2 server or exfiltration target)
  * user accounts (excluding generic ones such as root / Administrator, which
    would glue unrelated attacks together)
  * process images (excluding core OS binaries)
  * for alerts with no network or account indicator: the host itself

Each entity node is split into time "episodes": if an entity is not seen for
longer than ``max_gap`` it becomes a new node, so the same IP or host weeks
apart does not merge unrelated activity. Connected components of the graph
are incidents. Each incident is summarised with its hosts, attacker IPs,
users, processes, ATT&CK tactics (in kill-chain order) and techniques.

The module only needs ``networkx``; alerts can be Django model instances or
plain dicts, which keeps it unit-testable without a database.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Iterable, Optional

import networkx as nx

KILL_CHAIN_ORDER = [
    "reconnaissance", "resource-development", "initial-access", "execution",
    "persistence", "privilege-escalation", "defense-evasion", "credential-access",
    "discovery", "lateral-movement", "collection", "command-and-control",
    "exfiltration", "impact",
]

GENERIC_USERS = {
    "root", "admin", "administrator", "guest", "user", "test", "system",
    "local service", "network service", "nt authority\\system", "-", "n/a", "none",
    "anonymous", "anonymous logon",
}
CORE_OS_IMAGES = {
    "svchost.exe", "explorer.exe", "lsass.exe", "services.exe", "wininit.exe",
    "csrss.exe", "smss.exe", "winlogon.exe", "conhost.exe", "system",
}
IGNORED_IPS = {"", "-", "n/a", "127.0.0.1", "::1", "0.0.0.0", "localhost"}

DEFAULT_MAX_GAP = timedelta(minutes=30)


# ──────────────────────────────────────────────────────────────────────────────
# Normalised alert record
# ──────────────────────────────────────────────────────────────────────────────

@dataclass
class AlertRecord:
    alert_id: str
    timestamp: datetime
    agent_name: str = ""
    agent_ip: Optional[str] = None
    rule_id: str = ""
    rule_level: int = 0
    rule_description: str = ""
    mitre_tactic: list = field(default_factory=list)
    mitre_id: list = field(default_factory=list)
    raw_data: dict = field(default_factory=dict)

    @classmethod
    def from_any(cls, obj: Any) -> "AlertRecord":
        get = (obj.get if isinstance(obj, dict) else lambda k, d=None: getattr(obj, k, d))

        def _as_list(v):
            if not v:
                return []
            return list(v) if isinstance(v, (list, tuple)) else [v]

        return cls(
            alert_id=str(get("alert_id", "")),
            timestamp=get("timestamp"),
            agent_name=get("agent_name", "") or "",
            agent_ip=get("agent_ip"),
            rule_id=str(get("rule_id", "") or ""),
            rule_level=int(get("rule_level", 0) or 0),
            rule_description=get("rule_description", "") or "",
            mitre_tactic=[str(t).strip().lower().replace(" ", "-") for t in _as_list(get("mitre_tactic"))],
            mitre_id=[str(t) for t in _as_list(get("mitre_id"))],
            raw_data=get("raw_data") or {},
        )


def _data(rec: AlertRecord) -> dict:
    d = rec.raw_data.get("data", {}) if isinstance(rec.raw_data, dict) else {}
    return d if isinstance(d, dict) else {}


def _eventdata(rec: AlertRecord) -> dict:
    win = _data(rec).get("win", {})
    ev = win.get("eventdata", {}) if isinstance(win, dict) else {}
    return ev if isinstance(ev, dict) else {}


def source_ips(rec: AlertRecord) -> list[str]:
    d, ev = _data(rec), _eventdata(rec)
    vals = [d.get("src_ip"), d.get("srcip"), d.get("sourceip"), ev.get("ipAddress")]
    return [v for v in vals if isinstance(v, str) and v.strip().lower() not in IGNORED_IPS]


def dest_ips(rec: AlertRecord) -> list[str]:
    d = _data(rec)
    vals = [d.get("dest_ip"), d.get("dst_ip"), d.get("dstip")]
    return [v for v in vals if isinstance(v, str) and v.strip().lower() not in IGNORED_IPS]


def users(rec: AlertRecord) -> list[str]:
    d, ev = _data(rec), _eventdata(rec)
    vals = [d.get("user"), d.get("srcuser"), d.get("dstuser"),
            ev.get("targetUserName"), ev.get("subjectUserName")]
    return [v for v in vals if isinstance(v, str) and v.strip()]


def processes(rec: AlertRecord) -> list[str]:
    ev = _eventdata(rec)
    vals = [ev.get("image"), ev.get("sourceImage"), ev.get("newProcessName"), ev.get("processName")]
    out = []
    for v in vals:
        if isinstance(v, str) and v.strip():
            out.append(v.replace("\\\\", "\\").rsplit("\\", 1)[-1].lower())
    return out


def pivot_entities(rec: AlertRecord, agent_ips: set[str]) -> list[tuple[str, str]]:
    """Entities that link this alert to other steps of the same attack."""
    pivots: list[tuple[str, str]] = []
    for ip in source_ips(rec):
        pivots.append(("ip", ip))
    for ip in dest_ips(rec):
        if ip not in agent_ips:          # C2 / exfil target, not a monitored host
            pivots.append(("ip", ip))
    for u in users(rec):
        if u.strip().lower() not in GENERIC_USERS:
            pivots.append(("user", u.strip().lower()))
    for p in processes(rec):
        if p not in CORE_OS_IMAGES:
            pivots.append(("process", p))
    if not pivots:
        pivots.append(("host", rec.agent_name or "unknown-host"))
    # de-duplicate, keep order
    seen, out = set(), []
    for p in pivots:
        if p not in seen:
            seen.add(p)
            out.append(p)
    return out


# ──────────────────────────────────────────────────────────────────────────────
# Graph construction and incidents
# ──────────────────────────────────────────────────────────────────────────────

def build_entity_graph(alerts: Iterable[Any], max_gap: timedelta = DEFAULT_MAX_GAP) -> nx.Graph:
    """
    Bipartite graph of alert nodes ``("alert", id)`` and entity-episode nodes
    ``(kind, value, episode)``. Edges join an alert to each of its pivot
    entities. An entity unseen for longer than *max_gap* starts a new episode.
    """
    records = [a if isinstance(a, AlertRecord) else AlertRecord.from_any(a) for a in alerts]
    records = [r for r in records if r.timestamp is not None]
    records.sort(key=lambda r: r.timestamp)
    agent_ips = {r.agent_ip for r in records if r.agent_ip}

    G = nx.Graph()
    last_seen: dict[tuple[str, str], tuple[int, datetime]] = {}
    for rec in records:
        a_node = ("alert", rec.alert_id)
        G.add_node(a_node, kind="alert", record=rec)
        for ent in pivot_entities(rec, agent_ips):
            episode, last = last_seen.get(ent, (0, None))
            if last is not None and rec.timestamp - last > max_gap:
                episode += 1
            last_seen[ent] = (episode, rec.timestamp)
            e_node = (ent[0], ent[1], episode)
            G.add_node(e_node, kind=ent[0], value=ent[1])
            G.add_edge(a_node, e_node)
    G.graph["agent_ips"] = agent_ips
    return G


@dataclass
class Incident:
    records: list
    hosts: list
    attacker_ips: list
    internal_ips: list
    users: list
    processes: list
    tactics: list           # kill-chain order
    techniques: list
    max_level: int
    first_seen: datetime
    last_seen: datetime
    top_rules: list         # [(rule_id, description, count)]
    linked_by: list         # entity kinds that joined the alerts

    @property
    def n_alerts(self) -> int:
        return len(self.records)

    @property
    def span(self) -> timedelta:
        return self.last_seen - self.first_seen

    @property
    def risk_score(self) -> int:
        """Simple ranking: severity + breadth of kill chain + host spread."""
        return self.max_level * 2 + len(self.tactics) * 3 + len(self.hosts) * 2

    def explanation(self) -> str:
        who = ", ".join(self.attacker_ips) if self.attacker_ips else "no external IP (host-based activity)"
        stages = " → ".join(self.tactics) if self.tactics else "no ATT&CK tactic recorded"
        how = ", ".join(sorted(set(self.linked_by))) or "host"
        return (f"{self.n_alerts} alerts linked by shared {how}. Source: {who}. "
                f"Affected hosts: {', '.join(self.hosts) or 'unknown'}. Progression: {stages}.")


def incidents_from_graph(G: nx.Graph) -> list[Incident]:
    agent_ips = G.graph.get("agent_ips", set())
    out: list[Incident] = []
    for comp in nx.connected_components(G):
        recs = [G.nodes[n]["record"] for n in comp if G.nodes[n].get("kind") == "alert"]
        if not recs:
            continue
        recs.sort(key=lambda r: r.timestamp)
        linked_by = [G.nodes[n]["kind"] for n in comp
                     if G.nodes[n].get("kind") != "alert" and G.degree(n) > 1]
        all_ips = []
        for r in recs:
            all_ips += source_ips(r) + dest_ips(r)
        attacker = [ip for ip, _ in Counter(ip for ip in all_ips if ip not in agent_ips).most_common()]
        internal = [ip for ip, _ in Counter(ip for ip in all_ips if ip in agent_ips).most_common()]
        tactic_set = {t for r in recs for t in r.mitre_tactic}
        tactics = [t for t in KILL_CHAIN_ORDER if t in tactic_set] + sorted(tactic_set - set(KILL_CHAIN_ORDER))
        techniques = sorted({t for r in recs for t in r.mitre_id})
        rule_counter = Counter((r.rule_id, r.rule_description) for r in recs)
        out.append(Incident(
            records=recs,
            hosts=sorted({r.agent_name for r in recs if r.agent_name}),
            attacker_ips=attacker,
            internal_ips=internal,
            users=sorted({u for r in recs for u in users(r)}),
            processes=sorted({p for r in recs for p in processes(r)}),
            tactics=tactics,
            techniques=techniques,
            max_level=max(r.rule_level for r in recs),
            first_seen=recs[0].timestamp,
            last_seen=recs[-1].timestamp,
            top_rules=[(rid, desc, c) for (rid, desc), c in rule_counter.most_common(5)],
            linked_by=linked_by,
        ))
    out.sort(key=lambda i: (-i.risk_score, -i.n_alerts))
    return out


def correlate_alerts_graph(alerts: Iterable[Any], max_gap: timedelta = DEFAULT_MAX_GAP) -> list[Incident]:
    """Convenience wrapper: alerts → graph → ranked incidents."""
    return incidents_from_graph(build_entity_graph(alerts, max_gap=max_gap))


def _fmt_span(td: timedelta) -> str:
    secs = int(td.total_seconds())
    h, rem = divmod(secs, 3600)
    m, s = divmod(rem, 60)
    return f"{h}h {m}m" if h else (f"{m}m {s}s" if m else f"{s}s")


def format_incidents(incidents: list[Incident], limit: int = 8, min_alerts: int = 1) -> str:
    """Analyst-readable summary of the top incidents (used as tool output)."""
    shown = [i for i in incidents if i.n_alerts >= min_alerts][:limit]
    if not shown:
        return "No incidents found in this window."
    total_alerts = sum(i.n_alerts for i in incidents)
    lines = [f"=== Entity-graph correlation: {total_alerts} alerts → {len(incidents)} incident(s) "
             f"(showing top {len(shown)}) ==="]
    for n, inc in enumerate(shown, 1):
        lines += [
            "",
            f"Incident {n}  [risk {inc.risk_score}, max level {inc.max_level}]",
            f"  Summary   : {inc.explanation()}",
            f"  Window    : {inc.first_seen.strftime('%Y-%m-%d %H:%M:%S')} → "
            f"{inc.last_seen.strftime('%H:%M:%S')} ({_fmt_span(inc.span)})",
        ]
        if inc.attacker_ips:
            lines.append(f"  Attacker / external IPs : {', '.join(inc.attacker_ips[:5])}")
        if inc.internal_ips:
            lines.append(f"  Internal (agent) IPs    : {', '.join(inc.internal_ips[:5])}")
        lines.append(f"  Hosts     : {', '.join(inc.hosts)}")
        if inc.users:
            lines.append(f"  Users     : {', '.join(inc.users[:8])}")
        if inc.processes:
            lines.append(f"  Processes : {', '.join(inc.processes[:8])}")
        if inc.tactics:
            lines.append(f"  Kill chain: {' → '.join(inc.tactics)}")
        if inc.techniques:
            lines.append(f"  Techniques: {', '.join(inc.techniques[:10])}")
        lines.append("  Top rules :")
        for rid, desc, c in inc.top_rules[:3]:
            lines.append(f"    Rule {rid}: {desc[:110]} ({c}x)")
    return "\n".join(lines)
