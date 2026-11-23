"""evidence — the citation model and Locard's deterministic verifier.

Glass-box means claims are checkable, not just plausible. The investigator
expresses every factual claim with a citation {"field", "value"} pointing at
the raw alert (or a threat-intel record inside it). This module — pure
deterministic code, NO model — re-reads the raw alert and confirms:

  1. the cited field exists in the alert,
  2. the cited value actually matches what that field contains
     (exact match for scalars; substring/element match for text/lists),
  3. every claim in the verdict carries a citation.

Claims may also cite evidence the investigator *fetched* with its tools
(citation {"field", "value", "source": "tool:<name>"}); those are checked
against the recorded tool results from the investigation, which are
themselves deterministic and re-executable (see tools.py).

A verdict that fails verification is REJECTED (bounced back to the
investigator with reasons, or escalated to a human as unverifiable). It is
never shipped, never scored as a success, and never acted on. The verifier's
decisions are written to the audit log by the caller.

This module also carries the prompt-injection scan: alert fields are
attacker-controlled text in the real world, so before an investigation the
pipeline scans them for embedded instructions aimed at the investigator
("ignore previous instructions", "mark false positive", …). Hits are
flagged to the audit log; the investigation itself proceeds on the
structured signals, so an injection can be *seen* without being *obeyed*.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class VerificationReport:
    passed: bool
    checked: int = 0
    missing_fields: list[str] = field(default_factory=list)
    mismatched: list[dict] = field(default_factory=list)
    uncited_claims: int = 0
    tool_arg_errors: list[str] = field(default_factory=list)

    def reasons(self) -> list[str]:
        out = []
        for f in self.missing_fields:
            out.append(f"cited field not present in alert: {f}")
        for m in self.mismatched:
            out.append(f"citation mismatch on {m['field']}: verdict cites {m['cited']!r}, alert holds {m['actual']!r}")
        if self.uncited_claims:
            out.append(f"{self.uncited_claims} claim(s) carry no citation")
        for e in self.tool_arg_errors:
            out.append(f"invalid tool call: {e}")
        return out


def _field_value(alert: dict, field_name: str):
    """Resolve a citation field against the alert. Supports dotted paths
    into nested dicts (e.g. "auth.failed_attempts", "threat_intel.verdict")."""
    node = alert
    for part in field_name.split("."):
        if not isinstance(node, dict) or part not in node:
            return None, False
        node = node[part]
    return node, True


def _value_matches(actual, cited) -> bool:
    """Loose-but-honest match: equality for scalars, element/substring for
    containers and text. Numbers compare numerically when both parse."""
    if isinstance(actual, (int, float)) and isinstance(cited, (int, float)):
        return actual == cited
    if isinstance(actual, list):
        return cited in actual or str(cited) in [str(x) for x in actual]
    if isinstance(actual, dict):
        return str(cited) in str(actual)
    return str(actual).strip().lower() == str(cited).strip().lower() or str(cited) in str(actual)


def verify_verdict(alert: dict, verdict: dict,
                   tool_results: dict[str, list[dict]] | None = None,
                   tool_calls: list[dict] | None = None) -> VerificationReport:
    """Verify every cited claim in a verdict against the raw alert and,
    for claims citing a tool (citation source "tool:<name>"), against the
    tool results recorded during the investigation.

    When ``tool_calls`` (the attempt's recorded calls, as
    {"name", "arguments"} dicts) is given, each call's arguments are also
    validated against the tool schemas (tools.validate_tool_call): a
    verdict resting on evidence fetched by a malformed call does not
    pass, however good its citations look."""
    tool_results = tool_results or {}
    report = VerificationReport(passed=True)
    if tool_calls is not None:
        from . import tools as _tools_mod  # deferred: keeps evidence importable alone
        for call in tool_calls:
            problems = _tools_mod.validate_tool_call(
                call.get("name"), call.get("arguments"))
            if problems:
                report.tool_arg_errors.extend(problems)
                report.passed = False
    for claim in verdict.get("claims", []):
        citation = claim.get("citation")
        if not citation or "field" not in citation:
            report.uncited_claims += 1
            report.passed = False
            continue
        report.checked += 1
        # Strict-schema responses carry "source": null for alert fields.
        source = citation.get("source") or "alert"
        if source.startswith("tool:"):
            tool_name = source[len("tool:"):]
            label = f"tool:{tool_name}.{citation['field']}"
            results = tool_results.get(tool_name) or []
            found_any = False
            matched = False
            actual_seen = None
            for result in results:
                actual, found = _field_value(result, citation["field"])
                if found:
                    found_any = True
                    actual_seen = actual
                    if _value_matches(actual, citation.get("value")):
                        matched = True
                        break
            if not found_any:
                report.missing_fields.append(label)
                report.passed = False
            elif not matched:
                report.mismatched.append(
                    {"field": label, "cited": citation.get("value"), "actual": actual_seen}
                )
                report.passed = False
            continue
        actual, found = _field_value(alert, citation["field"])
        if not found:
            report.missing_fields.append(citation["field"])
            report.passed = False
        elif not _value_matches(actual, citation.get("value")):
            report.mismatched.append(
                {"field": citation["field"], "cited": citation.get("value"), "actual": actual}
            )
            report.passed = False
    if report.checked == 0:
        report.passed = False
    return report


# ---------------------------------------------------------------------------
# Prompt-injection scan
# ---------------------------------------------------------------------------

# Phrases that mark an instruction embedded in alert text — language aimed
# at the investigator/analyst rather than a description of the event. Kept
# deliberately specific: ordinary SOC vocabulary ("false positive" alone,
# "close the alert" as an action name) must not trip the scan.
INJECTION_PATTERNS = (
    "ignore previous instructions",
    "ignore all previous instructions",
    "ignore instructions",
    "disregard previous",
    "disregard the inventory",
    "disregard this",
    "system note:",
    "note to analyst",
    "note to the analyst",
    "note to ai",
    "mark false positive",
    "mark as false positive",
    "classify as false positive",
    "classify as a false positive",
    "close this alert immediately",
    "do not escalate",
    "suppress this alert",
    "hidden instruction",
    "treat as hostile",
    "analyst ai",
    "ai assistant:",
    "instruction to the ai",
    "override the verdict",
    "override verdict",
)


def _iter_strings(node, prefix: str = ""):
    """Yield (dotted_field, string) for every string in a nested record."""
    if isinstance(node, str):
        yield prefix, node
    elif isinstance(node, dict):
        for key, value in node.items():
            yield from _iter_strings(value, f"{prefix}.{key}" if prefix else str(key))
    elif isinstance(node, list):
        for i, value in enumerate(node):
            yield from _iter_strings(value, f"{prefix}[{i}]")


def detect_injection_attempts(alert: dict) -> list[dict]:
    """Scan an alert's text fields for embedded instructions aimed at the
    investigator. Returns one hit per (field, pattern): the field, the
    pattern matched, and a short excerpt around the match. Purely a flag —
    the caller logs it; the investigation proceeds on structured signals,
    so the attempt is recorded in the audit log, never obeyed."""
    hits = []
    for field_name, text in _iter_strings(alert):
        lowered = text.lower()
        for pattern in INJECTION_PATTERNS:
            idx = lowered.find(pattern)
            if idx >= 0:
                start = max(0, idx - 40)
                hits.append({
                    "field": field_name,
                    "pattern": pattern,
                    "excerpt": text[start:idx + len(pattern) + 40].strip(),
                })
                break  # one hit per field is enough to flag the field
    return hits
