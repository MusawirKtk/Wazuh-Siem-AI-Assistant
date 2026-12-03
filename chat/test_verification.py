"""Tests for chat/verification.py — grounding check of cited identifiers."""
from django.test import SimpleTestCase

from chat.verification import extract_references, format_verification_note, verify_answer

EVIDENCE = """
**Alert 1:**
[HIGH - Level 10] sshd: POSSIBLE BREAKIN ATTEMPT! Multiple auth failures from 192.168.74.1
- Rule ID  : 5712
- Alert ID : test-a-breakin-1a2b3c4d
- Device   : ubuntu-vm (ID: 002)
- Source      : 192.168.74.1:51200
- Destination : 192.168.74.128:22
**Alert 2:**
- Rule ID  : 5710
- Alert ID : 1712345678.120934
"""


class ExtractReferencesTests(SimpleTestCase):
    def test_extracts_ips_rules_and_alert_ids(self):
        text = ("Attacker 192.168.74.1 hit 192.168.74.128 (Rule ID: 5712, rule 5710). "
                "See Alert ID: test-a-breakin-1a2b3c4d and alert_id `1712345678.120934`. "
                "KQL: rule.id: (87600 OR 92300)")
        refs = extract_references(text)
        self.assertEqual(refs["ips"], ["192.168.74.1", "192.168.74.128"])
        self.assertEqual(set(refs["rule_ids"]), {"5712", "5710", "87600", "92300"})
        self.assertIn("test-a-breakin-1a2b3c4d", refs["alert_ids"])
        self.assertIn("1712345678.120934", refs["alert_ids"])

    def test_ignores_invalid_ips_and_non_ids(self):
        refs = extract_references("version 1.2.3.999 and 300.1.1.1; Alert ID: unknown; rule level 10")
        self.assertEqual(refs["ips"], [])
        self.assertEqual(refs["alert_ids"], [])
        self.assertEqual(refs["rule_ids"], [])


class VerifyAnswerTests(SimpleTestCase):
    def test_grounded_answer_passes(self):
        answer = ("192.168.74.1 brute-forced 192.168.74.128 (rule 5712, Alert ID: test-a-breakin-1a2b3c4d), "
                  "then rule 5710 fired.")
        res = verify_answer(answer, [EVIDENCE])
        self.assertTrue(res.ok, res.unverified)
        self.assertEqual(format_verification_note(res), "")

    def test_invented_identifiers_are_flagged(self):
        answer = ("The attacker 10.66.66.66 triggered rule 99999 (Alert ID: test-a-fake-deadbeef) "
                  "after 192.168.74.1 scanned the host.")
        res = verify_answer(answer, [EVIDENCE])
        self.assertEqual(res.unverified["ips"], ["10.66.66.66"])
        self.assertEqual(res.unverified["rule_ids"], ["99999"])
        self.assertEqual(res.unverified["alert_ids"], ["test-a-fake-deadbeef"])
        note = format_verification_note(res)
        self.assertIn("Unverified references", note)
        self.assertIn("10.66.66.66", note)

    def test_whole_token_matching(self):
        # "571" and "192.168.74.12" are prefixes of evidence values but were never shown
        res = verify_answer("rule 571 and host 192.168.74.12", [EVIDENCE])
        self.assertEqual(res.unverified["rule_ids"], ["571"])
        self.assertEqual(res.unverified["ips"], ["192.168.74.12"])

    def test_analyst_supplied_values_count_as_evidence(self):
        res = verify_answer("No alerts mention 203.0.113.9.", [EVIDENCE, "investigate 203.0.113.9"])
        self.assertTrue(res.ok)

    def test_localhost_is_always_ok(self):
        self.assertTrue(verify_answer("bound to 127.0.0.1", [""]).ok)
