"""
Grounding check for assistant answers.

After the LLM answers, every identifier it cites — alert IDs, IP addresses and
Wazuh rule IDs — is checked against the evidence that was actually put in
front of it (retrieved alert context, tool outputs, and the analyst's own
messages). Identifiers that never appeared in that evidence are reported as
unverified, so an analyst does not act on an invented IP or alert.

Pure functions only (no Django / LangChain imports) so the logic is easy to
unit-test and reuse in the evaluation harness.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Iterable

_IPV4_RE = re.compile(r"(?<![\d.])((?:\d{1,3}\.){3}\d{1,3})(?![\d.])")

# Rule IDs: "Rule 5710", "rule ID 5710", "Rule ID: 5710", "rule.id: 5710",
# "rule.id: (87600 OR 92300)", "Rule 5710 (desc)".
_RULE_SINGLE_RE = re.compile(r"\brule(?:[ _.-]?id)?\s*[:#=]?\s*`?(\d{2,6})\b", re.IGNORECASE)
_RULE_GROUP_RE = re.compile(r"\brule\.id\s*:\s*\(([^)]*)\)", re.IGNORECASE)

# Alert IDs: "Alert ID: 1712345678.1234", "alert_id `test-a-brute-1a2b3c4d`",
# Wazuh-style "1712345678.12345" ids after an alert label, and test ids.
_ALERT_LABEL_RE = re.compile(r"\balert[ _-]?id\s*[:#=]?\s*`?([A-Za-z0-9][A-Za-z0-9._\-]{3,80})", re.IGNORECASE)
_TEST_ID_RE = re.compile(r"\btest-[a-z0-9]+(?:-[a-z0-9]+)*-[0-9a-f]{8}\b", re.IGNORECASE)

# Documentation / placeholder addresses that are fine to mention.
_ALWAYS_OK_IPS = {"0.0.0.0", "127.0.0.1", "255.255.255.255"}


@dataclass
class VerificationResult:
    checked: dict = field(default_factory=lambda: {"alert_ids": [], "ips": [], "rule_ids": []})
    unverified: dict = field(default_factory=lambda: {"alert_ids": [], "ips": [], "rule_ids": []})

    @property
    def n_checked(self) -> int:
        return sum(len(v) for v in self.checked.values())

    @property
    def n_unverified(self) -> int:
        return sum(len(v) for v in self.unverified.values())

    @property
    def ok(self) -> bool:
        return self.n_unverified == 0

    def as_dict(self) -> dict:
        return {"checked": self.checked, "unverified": self.unverified,
                "n_checked": self.n_checked, "n_unverified": self.n_unverified}


def _valid_ipv4(s: str) -> bool:
    try:
        ipaddress.IPv4Address(s)
        return True
    except ValueError:
        return False


def _dedupe(items: Iterable[str]) -> list[str]:
    seen, out = set(), []
    for it in items:
        if it not in seen:
            seen.add(it)
            out.append(it)
    return out


def extract_references(text: str) -> dict:
    """Return the alert IDs, IPv4 addresses and rule IDs cited in *text*."""
    text = text or ""
    ips = [ip for ip in _IPV4_RE.findall(text) if _valid_ipv4(ip)]

    rules = list(_RULE_SINGLE_RE.findall(text))
    for group in _RULE_GROUP_RE.findall(text):
        rules.extend(re.findall(r"\d{2,6}", group))

    alert_ids = [a.rstrip(".,;:)`") for a in _ALERT_LABEL_RE.findall(text)]
    alert_ids += _TEST_ID_RE.findall(text)
    # A labelled value that is only a word (e.g. "Alert ID: unknown") is not an id.
    alert_ids = [a for a in alert_ids if re.search(r"\d", a) or _TEST_ID_RE.fullmatch(a)]

    return {
        "alert_ids": _dedupe(alert_ids),
        "ips": _dedupe(ips),
        "rule_ids": _dedupe(rules),
    }


def _token_in(token: str, haystack: str) -> bool:
    """Whole-token containment (so rule 571 does not match 5710)."""
    return re.search(r"(?<![\w.\-])" + re.escape(token) + r"(?![\w\-]|\.\d)", haystack) is not None


def verify_answer(answer: str, evidence: Iterable[str]) -> VerificationResult:
    """
    Check every identifier cited in *answer* against *evidence* (the texts the
    model was shown: retrieved alert context, tool outputs, the analyst's
    messages and recent conversation).
    """
    haystack = "\n".join(e for e in evidence if e)
    refs = extract_references(answer)
    result = VerificationResult()
    for kind, values in refs.items():
        for value in values:
            result.checked[kind].append(value)
            if kind == "ips" and value in _ALWAYS_OK_IPS:
                continue
            if not _token_in(value, haystack):
                result.unverified[kind].append(value)
    return result


def format_verification_note(result: VerificationResult) -> str:
    """Markdown note appended to the answer when something could not be verified."""
    if result.ok:
        return ""
    parts = []
    labels = {"alert_ids": "Alert IDs", "ips": "IPs", "rule_ids": "Rule IDs"}
    for kind, label in labels.items():
        vals = result.unverified[kind]
        if vals:
            parts.append(f"{label}: " + ", ".join(f"`{v}`" for v in vals[:10]))
    return (
        "\n\n---\n> ⚠ **Unverified references** — not found in the alert data retrieved for this "
        "answer, so treat them as unconfirmed: " + "; ".join(parts) + "."
    )
