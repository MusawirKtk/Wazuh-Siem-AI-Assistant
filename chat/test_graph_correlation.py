"""Tests for chat/graph_correlation.py — entity-graph incident building."""
from datetime import datetime, timedelta, timezone as dt_tz

from django.test import SimpleTestCase

from chat.graph_correlation import (
    build_entity_graph, correlate_alerts_graph, format_incidents, pivot_entities, AlertRecord,
)

T0 = datetime(2026, 12, 1, 10, 0, tzinfo=dt_tz.utc)
UBUNTU, WIN, HP = "ubuntu-vm", "WIN-WS01", "WIN-LT02"
UBUNTU_IP, WIN_IP, HP_IP = "10.0.0.10", "10.0.0.20", "10.0.0.30"
AGENT_IP = {UBUNTU: UBUNTU_IP, WIN: WIN_IP, HP: HP_IP}


def alert(aid, minute, host, tactic, src=None, dst=None, user=None, image=None, level=7, rule="100"):
    data = {}
    if src:
        data["src_ip"] = src
    if dst:
        data["dest_ip"] = dst
    if user:
        data["user"] = user
    if image:
        data["win"] = {"eventdata": {"image": image}}
    return {
        "alert_id": aid, "timestamp": T0 + timedelta(minutes=minute), "agent_name": host,
        "agent_ip": AGENT_IP[host], "rule_id": rule, "rule_level": level,
        "rule_description": f"{tactic} on {host}", "mitre_tactic": [tactic],
        "mitre_id": ["T1000"], "raw_data": {"data": data},
    }


def two_attacks():
    """Attack A: SSH brute force → pivot to Windows. Attack C: ransomware with C2 + lateral PtH."""
    a = [
        alert("a1", 0, UBUNTU, "reconnaissance", src="203.0.113.7", dst=UBUNTU_IP),
        alert("a2", 5, UBUNTU, "credential-access", src="203.0.113.7", dst=UBUNTU_IP, user="root"),
        alert("a3", 16, UBUNTU, "initial-access", src="203.0.113.7", dst=UBUNTU_IP, user="musawir"),
        alert("a4", 30, WIN, "lateral-movement", src="203.0.113.7", dst=WIN_IP, user="Administrator"),
    ]
    c = [
        alert("c1", 40, WIN, "initial-access", src="198.51.100.9", dst=WIN_IP),
        alert("c2", 42, WIN, "command-and-control", src=WIN_IP, dst="198.51.100.9"),
        alert("c3", 50, HP, "credential-access", src=WIN_IP, dst=HP_IP, user="Administrator"),
        alert("c4", 52, HP, "impact", src="198.51.100.9", dst=HP_IP, level=15),
    ]
    return a, c


class PivotTests(SimpleTestCase):
    def test_agent_destination_is_not_a_pivot_but_c2_is(self):
        rec = AlertRecord.from_any(alert("x", 0, WIN, "command-and-control", src=WIN_IP, dst="198.51.100.9"))
        pivots = pivot_entities(rec, {UBUNTU_IP, WIN_IP, HP_IP})
        self.assertIn(("ip", "198.51.100.9"), pivots)
        self.assertIn(("ip", WIN_IP), pivots)     # source IP always pivots
        rec2 = AlertRecord.from_any(alert("y", 0, UBUNTU, "discovery", src="203.0.113.7", dst=UBUNTU_IP))
        self.assertNotIn(("ip", UBUNTU_IP), pivot_entities(rec2, {UBUNTU_IP}))

    def test_generic_users_and_core_os_images_do_not_pivot(self):
        rec = AlertRecord.from_any(alert("x", 0, WIN, "execution", user="Administrator",
                                         image=r"C:\Windows\explorer.exe"))
        self.assertEqual(pivot_entities(rec, set()), [("host", WIN)])

    def test_host_only_alert_pivots_on_host(self):
        rec = AlertRecord.from_any(alert("x", 0, WIN, "defense-evasion"))
        self.assertEqual(pivot_entities(rec, set()), [("host", WIN)])


class IncidentTests(SimpleTestCase):
    def test_two_attacks_sharing_a_host_stay_separate(self):
        a, c = two_attacks()
        incidents = correlate_alerts_graph(a + c)
        groups = sorted(sorted(r.alert_id for r in inc.records) for inc in incidents)
        self.assertEqual(groups, [["a1", "a2", "a3", "a4"], ["c1", "c2", "c3", "c4"]])

    def test_incident_summary_fields(self):
        a, c = two_attacks()
        incidents = correlate_alerts_graph(a + c)
        ransom = next(i for i in incidents if any(r.alert_id == "c4" for r in i.records))
        self.assertEqual(ransom.hosts, [HP, WIN])
        self.assertEqual(ransom.attacker_ips[0], "198.51.100.9")
        self.assertIn(WIN_IP, ransom.internal_ips)
        self.assertEqual(ransom.tactics, ["initial-access", "credential-access",
                                          "command-and-control", "impact"])
        self.assertEqual(ransom.max_level, 15)
        # Highest risk first
        self.assertIs(incidents[0], ransom)

    def test_host_only_alerts_are_included(self):
        a, c = two_attacks()
        host_only = [alert("h1", 100, HP, "defense-evasion"), alert("h2", 105, HP, "execution")]
        incidents = correlate_alerts_graph(a + c + host_only)
        ids = sorted(sorted(r.alert_id for r in inc.records) for inc in incidents)
        self.assertIn(["h1", "h2"], ids)

    def test_time_gap_splits_same_entity(self):
        early = [alert("e1", 0, UBUNTU, "reconnaissance", src="203.0.113.7", dst=UBUNTU_IP)]
        late = [alert("l1", 300, UBUNTU, "reconnaissance", src="203.0.113.7", dst=UBUNTU_IP)]
        self.assertEqual(len(correlate_alerts_graph(early + late)), 2)
        self.assertEqual(len(correlate_alerts_graph(early + late, max_gap=timedelta(hours=6))), 1)

    def test_graph_is_bipartite_alert_entity(self):
        a, _ = two_attacks()
        G = build_entity_graph(a)
        for u, v in G.edges():
            kinds = {G.nodes[u]["kind"] == "alert", G.nodes[v]["kind"] == "alert"}
            self.assertEqual(kinds, {True, False})

    def test_format_incidents(self):
        a, c = two_attacks()
        text = format_incidents(correlate_alerts_graph(a + c))
        self.assertIn("8 alerts → 2 incident(s)", text)
        self.assertIn("198.51.100.9", text)
        self.assertIn("Kill chain", text)
        self.assertEqual(format_incidents([]), "No incidents found in this window.")
