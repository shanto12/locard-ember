#!/usr/bin/env python3
"""generate_heldout.py — held-out evaluation slice for Locard Ember.

Written AFTER the freeze of generate_alerts.py (see data/README.md) and
kept in a separate module so the frozen generator is untouched. These are
variants the dev loop never tuned against, on a NEW seed (2027):

  * conflicting intel / overlapping signals — two evidence sources
    disagree, or a benign explanation and a malicious tail coexist; the
    ground truth follows the deciding signal, named in the rationale.
  * threshold-adjacent — the deciding count sits just under or just over
    the round numbers an analyst (or a rule) would key on.
  * missing evidence — a frozen scenario with one evidence block
    deleted; the ground truth is what the remaining evidence supports
    (~5% of the slice).

Ground truth carries {"slice": "heldout", "variant": <kind>} so
evals/score.py reports this slice separately from the main set.

Usage:
    python3 data/generate_heldout.py --out data/alerts_heldout.jsonl
"""

from __future__ import annotations

import argparse
import json
import random
from datetime import datetime, timedelta, timezone

from generate_alerts import (World, base, gt, sc_impossible_travel_takeover,
                             sc_malware_beaconing, sc_password_typos_fp,
                             sc_ransomware_precursor, sc_vuln_scanner_fp)

SEED = 2027


def hv_gt(scenario, label, severity, rationale, variant, **extra):
    truth = gt(scenario, label, severity, rationale)
    truth.update({"slice": "heldout", "variant": variant})
    truth.update(extra)
    return truth


# ---------------------------------------------------------------------------
# Conflicting intel / overlapping signals
# ---------------------------------------------------------------------------

def hv_conflict_telemetry_beacon(rng, w, ts):
    user, disp = w.user()
    a = base(rng, w, ts, "edr", "CrowdStrike Falcon",
             "Periodic outbound connections from a host process")
    a["user"], a["user_display"] = user, disp
    a["host"] = w.host()
    a["domain"] = "telemetry.vendor-example.com"
    a["dst_ip"] = w.external_ip()
    a["process"] = {"name": "telemetry-agent.exe",
                    "path": "C:\\Program Files\\VendorTelemetry\\telemetry-agent.exe",
                    "signed": True, "publisher": "VendorTelemetry Inc"}
    a["network"] = {"connections": rng.randint(90, 200), "interval_seconds": 120,
                    "jitter_pct": 5, "bytes_out": rng.randint(2000, 9000)}
    a["threat_intel"] = {"ioc_match": False, "feed": "VirusTotal",
                         "verdict": "no_match — domain registered 3 years ago, known vendor telemetry endpoint"}
    return a, hv_gt("conflict_telemetry_beacon", "false_positive", "low",
                    "Periodicity is the only malicious-shaped signal: the process is a signed vendor telemetry agent, the domain is three years old, and intel is clean.",
                    "conflicting_intel")


def hv_conflict_stuffing_egress(rng, w, ts):
    a = base(rng, w, ts, "identity", "Microsoft Entra ID Protection",
             "High-volume failed sign-ins from a single source address")
    attempts = rng.randint(700, 1500)
    a["src_ip"] = f"10.40.{rng.randint(0, 255)}.{rng.randint(2, 254)}"
    a["auth"] = {"failed_attempts": attempts,
                 "distinct_users_targeted": rng.randint(80, 200),
                 "successful_signins": 0, "mfa_challenges_failed": 0,
                 "user_agent": "ContosoSSO/4.2", "protocol": "ROPC legacy auth",
                 "cause_note": "failures began minutes after the IdP outage notice; client retries with stale tokens"}
    a["threat_intel"] = {"ioc_match": False, "feed": "GreyNoise",
                         "verdict": "source is the corporate VPN egress NAT; no IOC match"}
    return a, hv_gt("conflict_stuffing_egress", "false_positive", "medium",
                    "Volume says credential stuffing, but the source is the corporate VPN egress, intel is clean, there are zero successes, and the client is the SSO agent retrying stale tokens after an IdP outage.",
                    "conflicting_intel")


def hv_conflict_exfil_ticket(rng, w, ts):
    user, disp = w.user()
    a = base(rng, w, ts, "siem", "Splunk Enterprise Security",
             "Large outbound upload to a consumer file-sharing service")
    a["user"], a["user_display"] = user, disp
    a["host"] = w.host()
    dom = rng.choice(["mega-sync-example.com", "fileshare-example.net"])
    a["domain"] = dom
    a["dst_ip"] = w.external_ip()
    a["network"] = {"bytes_out": rng.randint(300, 900) * 1_000_000,
                    "destination": dom, "upload_window_minutes": rng.randint(20, 60),
                    "context": "approved data-migration window, ticket MIG-3091, DLP exception on file"}
    a["process"] = {"name": "azcopy.exe", "path": "C:\\Program Files\\Microsoft\\azcopy.exe",
                    "signed": True, "publisher": "Microsoft"}
    return a, hv_gt("conflict_exfil_ticket", "benign_positive", "medium",
                    "The upload shape is exfiltration, but it runs a signed Microsoft copy tool inside an approved migration window with a DLP exception on ticket MIG-3091: real movement, authorised purpose.",
                    "overlapping_signals")


def hv_conflict_travel_mfa(rng, w, ts):
    user, disp = w.user()
    a = base(rng, w, ts, "identity", "Microsoft Entra ID Protection",
             "Impossible travel: sign-ins from Dallas and Bucharest 38 minutes apart")
    a["user"], a["user_display"] = user, disp
    a["host"] = w.host()
    a["auth"] = {"signins": [{"location": "Dallas, US", "minutes_ago": 38},
                             {"location": "Bucharest, RO", "minutes_ago": 0}],
                 "new_mfa_device_registered": True,
                 "mailbox_rule_created": "forward all mail to external address",
                 "travel_record_on_file": True,
                 "travel_note": "approved PTO in HR system, destination listed as Lisbon, PT"}
    a["src_ip"] = w.external_ip()
    return a, hv_gt("conflict_travel_mfa", "true_positive", "critical",
                    "The travel record covers Lisbon, not Bucharest, and no trip explains registering a new MFA device and an external mail-forwarding rule minutes later: the benign signal is stale, the malicious tail decides.",
                    "overlapping_signals")


def hv_conflict_scanner_exploit(rng, w, ts):
    a = base(rng, w, ts, "siem", "Splunk Enterprise Security",
             "Exploitation attempts against a production database from an internal host")
    a["src_ip"] = w.scanner_ip
    a["host"] = "SRV-DB-01"
    a["network"] = {"requests": rng.randint(300, 900),
                    "payloads": "union-select and xp_cmdshell probe strings against SRV-DB-01",
                    "asset_inventory_note": "10.30.0.15 is the authorised Qualys scanner, weekly scan window Sat 01:00-05:00",
                    "engagement": "PT-2026-014 authorised penetration test, scope: web tier only"}
    a["threat_intel"] = {"ioc_match": True, "feed": "GreyNoise",
                         "verdict": "source IP observed in exploitation attempts against database services"}
    return a, hv_gt("conflict_scanner_exploit", "true_positive", "high",
                    "The inventory note and the engagement explain port scans of the web tier — not xp_cmdshell payloads against a production database outside the engagement scope, corroborated by intel on the source.",
                    "conflicting_intel")


def hv_conflict_updater_flagged(rng, w, ts):
    user, disp = w.user()
    a = base(rng, w, ts, "edr", "CrowdStrike Falcon",
             "Unsigned binary executed from a temp directory")
    a["user"], a["user_display"] = user, disp
    a["host"] = w.host()
    a["process"] = {"name": "ZoomUpdater.exe",
                    "path": "C:\\Users\\Public\\AppData\\Local\\Temp\\",
                    "signed": False, "parent": "zoom.exe"}
    a["domain"] = "download.zoom.com"
    a["threat_intel"] = {"ioc_match": True, "feed": "VirusTotal",
                         "verdict": "file hash is a repacked variant flagged in an active malware campaign — trojanised updater, not the vendor build"}
    return a, hv_gt("conflict_updater_flagged", "true_positive", "high",
                    "Packaging says vendor updater, but the intel verdict is decisive the other way: the hash is a repacked, campaign-flagged variant, not the published build.",
                    "conflicting_intel")


def hv_conflict_admin_outside_window(rng, w, ts):
    user, disp = w.user()
    actor, actor_disp = w.admin()
    a = base(rng, w, ts, "identity", "Microsoft Entra ID Protection",
             "User added to Domain Admins outside a change window")
    a["user"], a["user_display"] = user, disp
    a["host"] = "SRV-DC-01"
    a["auth"] = {"action": "Add member to Domain Admins", "actor": actor,
                 "actor_is_admin": True, "local_time": "03:40",
                 "change_ticket": "CHG-90210 (approved, window today 13:00-17:00)",
                 "approval_record": "manager + CAB approval on ticket"}
    return a, hv_gt("conflict_admin_outside_window", "true_positive", "high",
                    "The admin and the ticket are genuine, but the action ran at 03:40 — ten hours outside the ticket's approved 13:00-17:00 window. The ticket does not cover this execution.",
                    "conflicting_intel")


def hv_conflict_dormant_leave(rng, w, ts):
    user, disp = w.user()
    a = base(rng, w, ts, "identity", "Okta System Log",
             "Dormant account reactivated and accessed file shares")
    a["user"], a["user_display"] = user, disp
    a["host"] = "SRV-FILE-01"
    a["src_ip"] = w.internal_ip()
    a["auth"] = {"days_since_last_logon": rng.randint(190, 260),
                 "hr_status": "active — returned from parental leave on Nov 10",
                 "shares_accessed": ["Team-Projects"], "mfa": "enrolled, push approved"}
    return a, hv_gt("conflict_dormant_leave", "benign_positive", "low",
                    "The dormancy is fully explained by parental leave on file in HR; the return sign-in is MFA-approved from an internal IP to the user's own team share.",
                    "conflicting_intel")


# ---------------------------------------------------------------------------
# Threshold-adjacent
# ---------------------------------------------------------------------------

def hv_thresh_brute_under(rng, w, ts):
    user, disp = w.user()
    a = base(rng, w, ts, "siem", "Splunk Enterprise Security",
             "Brute-force sign-in succeeded after repeated failures")
    fails = rng.randint(34, 39)
    a["user"], a["user_display"] = user, disp
    a["host"] = "SRV-VPN-01"
    a["src_ip"] = w.external_ip()
    a["auth"] = {"failed_attempts": fails, "successful_signins": 1,
                 "same_source_ip": True, "service": "VPN gateway", "mfa": "not enrolled"}
    a["threat_intel"] = {"ioc_match": True, "feed": "GreyNoise",
                         "verdict": "IP observed scanning VPN gateways"}
    return a, hv_gt("threshold_brute_under", "true_positive", "high",
                    f"{fails} failures then a success from the same flagged IP against an account with no MFA — just under any round-number threshold, and the pattern still decides it.",
                    "threshold_adjacent")


def hv_thresh_brute_attempt(rng, w, ts):
    user, disp = w.user()
    a = base(rng, w, ts, "siem", "Splunk Enterprise Security",
             "Sustained failed sign-ins against the VPN gateway from one external IP")
    fails = rng.randint(44, 58)
    a["user"], a["user_display"] = user, disp
    a["host"] = "SRV-VPN-01"
    a["src_ip"] = w.external_ip()
    a["auth"] = {"failed_attempts": fails, "successful_signins": 0,
                 "same_source_ip": True, "service": "VPN gateway", "mfa": "enrolled"}
    a["threat_intel"] = {"ioc_match": True, "feed": "GreyNoise",
                         "verdict": "IP observed scanning VPN gateways"}
    return a, hv_gt("threshold_brute_attempt", "true_positive", "medium",
                    "A genuine brute-force attempt that failed: the attack is real even though no sign-in succeeded — an attack event is not noise.",
                    "threshold_adjacent")


def hv_thresh_exfil_under(rng, w, ts):
    user, disp = w.user()
    a = base(rng, w, ts, "siem", "Splunk Enterprise Security",
             "Outbound upload to a consumer file-sharing service")
    a["user"], a["user_display"] = user, disp
    a["host"] = w.host()
    dom = rng.choice(["mega-sync-example.com", "anonfiles-example.org"])
    a["domain"] = dom
    a["dst_ip"] = w.external_ip()
    a["network"] = {"bytes_out": rng.randint(70, 95) * 1_000_000,
                    "destination": dom, "upload_window_minutes": rng.randint(6, 15)}
    a["process"] = {"name": "chrome.exe",
                    "path": "C:\\Program Files\\Google\\Chrome\\chrome.exe", "signed": True}
    return a, hv_gt("threshold_exfil_under", "true_positive", "medium",
                    "Just under the 100 MB round number, but tens of MB to a consumer file-share in minutes with no business process behind it is still exfiltration.",
                    "threshold_adjacent")


def hv_thresh_exfil_sync(rng, w, ts):
    user, disp = w.user()
    a = base(rng, w, ts, "siem", "Splunk Enterprise Security",
             "Large outbound upload from a workstation")
    a["user"], a["user_display"] = user, disp
    a["host"] = w.host()
    a["domain"] = "contoso-my.sharepoint.com"
    a["dst_ip"] = w.external_ip()
    a["network"] = {"bytes_out": rng.randint(110, 160) * 1_000_000,
                    "destination": "contoso-my.sharepoint.com",
                    "upload_window_minutes": rng.randint(30, 90),
                    "context": "OneDrive sync after laptop replacement, device enrolled Nov 18"}
    a["process"] = {"name": "OneDrive.exe",
                    "path": "C:\\Program Files\\Microsoft OneDrive\\OneDrive.exe",
                    "signed": True, "publisher": "Microsoft"}
    return a, hv_gt("threshold_exfil_sync", "false_positive", "low",
                    "Over the 100 MB line, but the destination is the corporate SharePoint tenant and the process is the signed OneDrive client syncing a replaced laptop: the destination decides, not the volume.",
                    "threshold_adjacent")


def hv_thresh_dns_under(rng, w, ts):
    user, disp = w.user()
    a = base(rng, w, ts, "siem", "Splunk Enterprise Security",
             "High-entropy DNS queries consistent with tunnelling")
    a["user"], a["user_display"] = user, disp
    a["host"] = w.host()
    dom = w.rare_domain()
    a["domain"] = dom
    a["network"] = {"dns_queries": rng.randint(700, 950), "record_type": "TXT",
                    "avg_subdomain_length": rng.randint(40, 50),
                    "unique_subdomains": rng.randint(650, 900)}
    return a, hv_gt("threshold_dns_under", "true_positive", "medium",
                    "Just under a thousand queries, but hundreds of unique high-entropy TXT subdomains to one rare domain is tunnelling at any count.",
                    "threshold_adjacent")


def hv_thresh_beacon_sparse(rng, w, ts):
    user, disp = w.user()
    a = base(rng, w, ts, "edr", "CrowdStrike Falcon",
             "Low-and-slow outbound beaconing to a rare domain from an unsigned process")
    a["user"], a["user_display"] = user, disp
    a["host"] = w.host()
    dom = w.rare_domain()
    a["domain"] = dom
    a["dst_ip"] = w.external_ip()
    a["process"] = {"name": "rundll32.exe", "path": "C:\\Users\\Public\\rundll32.exe",
                    "signed": False, "parent": "explorer.exe"}
    a["network"] = {"connections": rng.randint(15, 30), "interval_seconds": 300,
                    "jitter_pct": 3, "bytes_out": rng.randint(300, 900)}
    a["threat_intel"] = {"ioc_match": True, "feed": "VirusTotal",
                         "verdict": "domain first seen 5 days ago, flagged by 2 engines"}
    return a, hv_gt("threshold_beacon_sparse", "true_positive", "high",
                    "Only a handful of connections — low-and-slow is the point. An unsigned rundll32 in a public folder checking in at a fixed 300s interval to a 5-day-old flagged domain is C2.",
                    "threshold_adjacent")


def hv_thresh_dormant_under(rng, w, ts):
    user, disp = w.user()
    a = base(rng, w, ts, "identity", "Okta System Log",
             "Dormant account reactivated and accessed file shares")
    a["user"], a["user_display"] = user, disp
    a["host"] = "SRV-FILE-01"
    a["src_ip"] = w.external_ip()
    days = rng.randint(120, 170)
    a["auth"] = {"days_since_last_logon": days, "hr_status": "terminated 4 months ago",
                 "shares_accessed": ["Finance"], "mfa": "not enrolled"}
    return a, hv_gt("threshold_dormant_under", "true_positive", "high",
                    f"Dormant {days} days — under the six-month round number — but the account belongs to a terminated employee, signs in from an external IP with no MFA, and reads Finance: stale-access compromise.",
                    "threshold_adjacent")


def hv_thresh_rename_slow(rng, w, ts):
    user, disp = w.user()
    a = base(rng, w, ts, "edr", "CrowdStrike Falcon",
             "Shadow-copy deletion and file rename behaviour")
    a["user"], a["user_display"] = user, disp
    a["host"] = rng.choice(["SRV-FILE-01", w.host()])
    a["process"] = {"name": "powershell.exe",
                    "path": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                    "signed": True,
                    "command_line": "vssadmin delete shadows /all /quiet",
                    "spawned_by": "unknown.tmp.exe"}
    a["network"] = {"files_renamed_per_min": rng.randint(25, 60),
                    "new_extension": ".locked"}
    return a, hv_gt("threshold_rename_slow", "true_positive", "critical",
                    "The rename rate is throttled well below the usual hundreds per minute, but vssadmin shadow deletion plus a .locked extension is ransomware at any speed.",
                    "threshold_adjacent")


# ---------------------------------------------------------------------------
# Missing evidence — frozen scenarios with one block deleted
# ---------------------------------------------------------------------------

def _derived(rng, w, ts, builder, *, drop, scenario, label, severity,
             rationale, missing):
    a, _truth = builder(rng, w, ts)
    for path in drop:
        node = a
        parts = path.split(".")
        for part in parts[:-1]:
            node = node.get(part) or {}
        node.pop(parts[-1], None)
    return a, hv_gt(scenario, label, severity, rationale, "missing_evidence",
                    missing_blocks=missing)


def hv_missing_intel_beaconing(rng, w, ts):
    return _derived(
        rng, w, ts, sc_malware_beaconing, drop=["threat_intel"],
        scenario="missing_intel_beaconing", label="true_positive", severity="high",
        rationale="Threat-intel block missing from the record; the unsigned process in a public folder beaconing at a fixed interval to a rare domain still decides it.",
        missing=["threat_intel"])


def hv_missing_signins_takeover(rng, w, ts):
    return _derived(
        rng, w, ts, sc_impossible_travel_takeover, drop=["auth.signins"],
        scenario="missing_signins_takeover", label="true_positive", severity="critical",
        rationale="The sign-in list is missing, but a new MFA device plus an external mail-forwarding rule with no travel record is a takeover sequence on its own.",
        missing=["auth.signins"])


def hv_missing_process_ransomware(rng, w, ts):
    return _derived(
        rng, w, ts, sc_ransomware_precursor, drop=["process"],
        scenario="missing_process_ransomware", label="true_positive", severity="high",
        rationale="Process block missing, so the shadow-deletion command line is unseen; mass renames to .locked at hundreds per minute still indicate detonation. Severity held at high without the process evidence.",
        missing=["process"])


def hv_missing_note_scanner(rng, w, ts):
    return _derived(
        rng, w, ts, sc_vuln_scanner_fp, drop=["network.asset_inventory_note"],
        scenario="missing_note_scanner", label="false_positive", severity="low",
        rationale="The inventory note that normally settles this alert is missing; the source still sits in the scanner host range and the scan shape is unchanged, so the least-wrong label stands — flagged as an evidence gap.",
        missing=["network.asset_inventory_note"])


def hv_missing_cause_typos(rng, w, ts):
    return _derived(
        rng, w, ts, sc_password_typos_fp, drop=["auth.cause_note", "auth.device"],
        scenario="missing_cause_typos", label="false_positive", severity="low",
        rationale="Cause note and device fields missing; single-digit-to-low-teens failures then a success from an internal IP is still the typo pattern, not an attack.",
        missing=["auth.cause_note", "auth.device"])


# ---------------------------------------------------------------------------
# Driver — explicit composition; missing-evidence is 10/202 ≈ 5%
# ---------------------------------------------------------------------------

SPEC = (
    [(b, 12) for b in (
        hv_conflict_telemetry_beacon, hv_conflict_stuffing_egress,
        hv_conflict_exfil_ticket, hv_conflict_travel_mfa,
        hv_conflict_scanner_exploit, hv_conflict_updater_flagged,
        hv_conflict_admin_outside_window, hv_conflict_dormant_leave,
        hv_thresh_brute_under, hv_thresh_brute_attempt,
        hv_thresh_exfil_under, hv_thresh_exfil_sync,
        hv_thresh_dns_under, hv_thresh_beacon_sparse,
        hv_thresh_dormant_under, hv_thresh_rename_slow,
    )]
    + [(b, 2) for b in (
        hv_missing_intel_beaconing, hv_missing_signins_takeover,
        hv_missing_process_ransomware, hv_missing_note_scanner,
        hv_missing_cause_typos,
    )]
)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=SEED,
                        help="RNG seed (held-out seed, distinct from all frozen sets)")
    parser.add_argument("--out", default="alerts_heldout.jsonl")
    args = parser.parse_args()

    rng = random.Random(args.seed)
    world = World(rng)
    start = datetime(2026, 11, 16, tzinfo=timezone.utc)
    rows = []
    i = 0
    for builder, count in SPEC:
        for _ in range(count):
            ts = start + timedelta(seconds=rng.randint(0, 5 * 24 * 3600))
            alert, truth = builder(rng, world, ts)
            i += 1
            alert["alert_id"] = f"ALT-HO-{i:04d}"
            alert["ground_truth"] = truth
            rows.append(alert)

    rows.sort(key=lambda r: r["ts"])
    with open(args.out, "w", encoding="utf-8") as fh:
        for row in rows:
            fh.write(json.dumps(row) + "\n")

    from collections import Counter
    print(f"Wrote {len(rows)} held-out alerts to {args.out} (seed {args.seed})")
    print("Label distribution:",
          dict(Counter(r["ground_truth"]["label"] for r in rows)))
    print("Variant distribution:",
          dict(Counter(r["ground_truth"]["variant"] for r in rows)))


if __name__ == "__main__":
    main()
