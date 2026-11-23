#!/usr/bin/env python3
"""handwritten_alerts.py — 30 hand-written evaluation alerts for Locard Ember.

Each alert below is written out individually — no scenario templates, no
RNG — and derived from a public incident pattern (MFA fatigue, device-code
phishing, AiTM session proxying, malicious OAuth consent, Kerberoasting,
IMDS credential theft, business email compromise, golden-ticket forgery,
…). Ground truth carries {"slice": "handwritten"} so evals/score.py
always reports this set separately from the templated sets.

Incident-derived sets skew malicious, and this one does too
(16 true / 7 false / 7 benign positives): it is a hard slice, not a queue
sample. All data is synthetic — documentation-range IPs, fictional
domains, invented names.

Usage:
    python3 data/handwritten_alerts.py --out data/alerts_handwritten.jsonl
"""

from __future__ import annotations

import argparse
import json


def _alert(alert_id, ts, source, vendor, title, *, host=None, user=None,
           user_display=None, src_ip=None, dst_ip=None, domain=None,
           process=None, auth=None, network=None, threat_intel=None,
           scenario, label, severity, rationale):
    return {
        "alert_id": alert_id, "ts": ts, "source": source, "vendor": vendor,
        "title": title, "host": host, "user": user,
        "user_display": user_display, "src_ip": src_ip, "dst_ip": dst_ip,
        "domain": domain, "process": process, "auth": auth,
        "network": network,
        "threat_intel": threat_intel if threat_intel is not None else
        {"ioc_match": False, "feed": None, "verdict": "no_match"},
        "ground_truth": {"scenario": scenario, "label": label,
                         "severity": severity, "rationale": rationale,
                         "slice": "handwritten"},
    }


ALERTS = [
    # 1 — MFA fatigue (push bombing), then an approval the user denies making.
    _alert(
        "ALT-HW-001", "2026-11-17T02:47:11Z", "identity", "Okta System Log",
        "MFA push approved after 47 challenges in 20 minutes",
        user="d.okafor", user_display="David Okafor", host="LT-2044",
        src_ip="198.51.100.77",
        auth={"mfa_challenges_failed": 46, "mfa_pushes_sent": 47,
              "successful_signins": 1, "signins": [
                  {"location": "Lagos, NG", "minutes_ago": 0}],
              "user_report": "user states they never approved a push and were asleep"},
        threat_intel={"ioc_match": True, "feed": "GreyNoise",
                      "verdict": "IP seen in MFA-fatigue campaigns this week"},
        scenario="handwritten_mfa_fatigue", label="true_positive",
        severity="high",
        rationale="47 pushes in 20 minutes ending in one approval at 02:47 that the user disowns, from an IP GreyNoise ties to fatigue campaigns: the approval was bombed out of the user."),

    # 2 — Device-code phishing flow completed on a lookalike page.
    _alert(
        "ALT-HW-002", "2026-11-17T09:14:52Z", "identity",
        "Microsoft Entra ID Protection",
        "Device code sign-in completed from an unrecognised ASN",
        user="s.lindqvist", user_display="Sofia Lindqvist", host=None,
        src_ip="203.0.113.190",
        auth={"protocol": "device code flow", "successful_signins": 1,
              "device": "unknown — no compliant device record",
              "signins": [{"location": "Dallas, US", "minutes_ago": 3},
                          {"location": "Amsterdam, NL", "minutes_ago": 0}],
              "context": "token redeemed from a second IP 3 minutes after the code was entered"},
        scenario="handwritten_device_code_phish", label="true_positive",
        severity="critical",
        rationale="A device-code flow — the classic consent-phishing vector — completed from an unknown device, with the token immediately exercised from a second country: the user was talked into authorising the attacker's session."),

    # 3 — Malicious OAuth consent grant to a typosquat app.
    _alert(
        "ALT-HW-003", "2026-11-17T11:02:37Z", "identity",
        "Microsoft Entra ID Protection",
        "User consented to an unverified OAuth app with mail and file permissions",
        user="r.patel", user_display="Raj Patel", host="WS-1077",
        auth={"action": "OAuth consent grant", "app_name": "DocuSign Pro",
              "app_publisher": "unverified — 'Docusign Inc.' (no verified domain)",
              "scopes_granted": ["Files.ReadWrite.All", "Mail.Read", "offline_access"],
              "other_tenants_consented": 3},
        scenario="handwritten_malicious_oauth_consent", label="true_positive",
        severity="high",
        rationale="Consent to an unverified lookalike publisher for offline mail and file access — the persistence mechanism of consent phishing; only three other tenants ever granted it."),

    # 4 — AiTM reverse-proxy session theft.
    _alert(
        "ALT-HW-004", "2026-11-17T13:45:09Z", "identity",
        "Microsoft Entra ID Protection",
        "Session cookie replayed from a second country 12 minutes after sign-in",
        user="mrossi", user_display="Marco Rossi", host="LT-2119",
        src_ip="192.0.2.44", domain="login.contoso-secure-example.com",
        auth={"signins": [{"location": "Milan, IT", "minutes_ago": 12},
                          {"location": "Moscow, RU", "minutes_ago": 0}],
              "session_id": "same session token presented from both IPs",
              "user_agent": "differs between the two presentations"},
        threat_intel={"ioc_match": True, "feed": "VirusTotal",
                      "verdict": "sign-in domain is a 1-day-old lookalike of the corporate IdP"},
        scenario="handwritten_aitm_proxy", label="true_positive",
        severity="critical",
        rationale="The same session token presented from Milan and Moscow 12 minutes apart, via a day-old IdP lookalike domain: an adversary-in-the-middle proxy stole the session, MFA included."),

    # 5 — Help-desk social engineering: verification override, password + MFA reset.
    _alert(
        "ALT-HW-005", "2026-11-17T16:20:41Z", "identity", "Okta System Log",
        "Password and MFA reset by help desk after failed identity verification",
        user="k.tanaka", user_display="Kenji Tanaka", host=None,
        src_ip="198.51.100.201",
        auth={"action": "password reset + MFA factor reset",
              "context": "caller failed 2 of 3 verification questions; agent override code used; no manager approval recorded",
              "successful_signins": 1,
              "signins": [{"location": "Jakarta, ID", "minutes_ago": 0}]},
        scenario="handwritten_helpdesk_social_engineering",
        label="true_positive", severity="critical",
        rationale="A caller who failed identity verification still got a password and MFA reset via an agent override, followed by a sign-in from Jakarta: the help desk was the attack surface."),

    # 6 — Kerberoasting: RC4 service tickets for many SPNs from one account.
    _alert(
        "ALT-HW-006", "2026-11-17T19:03:26Z", "siem",
        "Splunk Enterprise Security",
        "Service ticket requests with RC4 downgrade for 14 SPNs in 3 minutes",
        user="j.brown", user_display="James Brown", host="WS-1031",
        src_ip="10.20.14.31",
        auth={"protocol": "Kerberos", "service_tickets_requested": 14,
              "encryption": "RC4 (etype 23) requested where AES is standard",
              "context": "requesting account has no service-administration duties"},
        scenario="handwritten_kerberoasting", label="true_positive",
        severity="medium",
        rationale="Fourteen RC4-downgraded service tickets in three minutes from an ordinary user account is Kerberoasting — harvesting crackable service-account hashes, quiet but unambiguous."),

    # 7 — Cryptomining on a developer workstation.
    _alert(
        "ALT-HW-007", "2026-11-18T00:12:58Z", "edr", "CrowdStrike Falcon",
        "Sustained GPU load and stratum connection from a workstation",
        user="e.moreau", user_display="Emma Moreau", host="WS-1188",
        dst_ip="203.0.113.66", domain="pool.minexmr-example.com",
        process={"name": "xmrig.exe", "path": "C:\\Users\\e.moreau\\AppData\\Roaming\\xmrig.exe",
                 "signed": False},
        network={"connections": 38, "context": "GPU at 98% for 6 hours; stratum protocol on port 4444"},
        threat_intel={"ioc_match": True, "feed": "VirusTotal",
                      "verdict": "domain is a known cryptomining pool endpoint"},
        scenario="handwritten_cryptomining", label="true_positive",
        severity="medium",
        rationale="An unsigned xmrig in a roaming profile holding a stratum connection to a known pool with the GPU pinned for six hours: unauthorised mining, whatever else it may also be."),

    # 8 — Remote-access scam tool installed after a 'support' call.
    _alert(
        "ALT-HW-008", "2026-11-18T08:31:14Z", "edr", "CrowdStrike Falcon",
        "Remote access tool installed and connected minutes after an inbound call",
        user="g.haddad", user_display="Grace Haddad", host="LT-2073",
        src_ip="192.0.2.140",
        process={"name": "AnyDesk.exe", "path": "C:\\Users\\Public\\Downloads\\AnyDesk.exe",
                 "signed": True, "publisher": "AnyDesk Software"},
        network={"context": "inbound remote session accepted 4 minutes after install; browser opened to two banking sites during the session"},
        auth={"context": "user reports a caller claiming to be 'Microsoft support' told them to install it"},
        scenario="handwritten_remote_access_scam", label="true_positive",
        severity="high",
        rationale="AnyDesk installed from Downloads, an inbound session accepted within minutes, and banking sites opened during it — the remote-access scam pattern end to end, in the user's own report."),

    # 9 — Fake take-home 'coding test' from a recruiter message.
    _alert(
        "ALT-HW-009", "2026-11-18T10:05:33Z", "edr", "CrowdStrike Falcon",
        "Node postinstall script spawned PowerShell with an encoded command",
        user="t.novak", user_display="Tomas Novak", host="LT-2150",
        dst_ip="198.51.100.99", domain="cdn-update-881.top",
        process={"name": "powershell.exe",
                 "path": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                 "signed": True, "parent": "node.exe",
                 "command_line": "powershell -enc SQBFAFgA... (base64, 2,204 chars)"},
        auth={"context": "user cloned a 'take-home assessment' repo linked from a recruiter direct message 20 minutes earlier"},
        threat_intel={"ioc_match": True, "feed": "VirusTotal",
                      "verdict": "domain first seen today, flagged by 4 engines"},
        scenario="handwritten_fake_coding_test", label="true_positive",
        severity="high",
        rationale="An npm postinstall step spawning encoded PowerShell that calls a day-old flagged domain, right after cloning a stranger's 'assessment' repo: the fake-interview malware pattern."),

    # 10 — DLL sideloading into a signed media player.
    _alert(
        "ALT-HW-010", "2026-11-18T12:40:02Z", "edr", "CrowdStrike Falcon",
        "Signed application loaded an unsigned DLL from a user-writable folder",
        user="a.osei", user_display="Aisha Osei", host="WS-1240",
        dst_ip="203.0.113.12", domain="static-cache-204.click",
        process={"name": "vlc.exe", "path": "C:\\Users\\a.osei\\Downloads\\vlc\\vlc.exe",
                 "signed": True, "parent": "explorer.exe",
                 "command_line": "loaded version.dll (unsigned) from the application directory"},
        network={"connections": 12, "interval_seconds": 90, "jitter_pct": 6,
                 "bytes_out": 1400},
        threat_intel={"ioc_match": True, "feed": "VirusTotal",
                      "verdict": "domain first seen 3 days ago, flagged by 3 engines"},
        scenario="handwritten_dll_sideloading", label="true_positive",
        severity="high",
        rationale="A signed player running from Downloads, an unsigned DLL beside it, then fixed-interval calls to a 3-day-old flagged domain: sideloaded C2 wearing a trusted binary."),

    # 11 — EC2 instance-role credentials used from outside the VPC.
    _alert(
        "ALT-HW-011", "2026-11-18T15:17:47Z", "siem",
        "Splunk Enterprise Security",
        "Instance role credentials used from an external IP (CloudTrail)",
        user="svc_web_prod", user_display="Service Role (web-prod)",
        src_ip="192.0.2.88",
        auth={"action": "GetSessionToken + ListBuckets + GetObject",
              "context": "credentials issued to EC2 instance i-0abc123 in vpc-77; calls originate from an IP with no AWS association",
              "service": "AWS CloudTrail via Splunk"},
        network={"context": "41 GetObject calls against a backups bucket in 9 minutes"},
        scenario="handwritten_imds_credential_theft", label="true_positive",
        severity="critical",
        rationale="Instance-role credentials are only ever valid from the instance; exercised from an unrelated external IP against a backups bucket, they are stolen — the IMDS theft pattern."),

    # 12 — Mailbox rule + lookalike-domain invoice (BEC).
    _alert(
        "ALT-HW-012", "2026-11-18T17:52:20Z", "identity",
        "Microsoft Entra ID Protection",
        "Mailbox rule created; payment-change request from a lookalike vendor domain",
        user="f.ali", user_display="Fatima Ali", host="WS-1315",
        domain="contoso-vendor-billing-example.com",
        auth={"mailbox_rule_created": "move mail from 'vendor' to RSS Feeds folder and mark read",
              "context": "AP clerk's mailbox; two hours later a bank-detail change request arrived from a one-letter-off vendor domain",
              "action": "Inbox rule created via Outlook on the web from a new session"},
        scenario="handwritten_bec_invoice_fraud", label="true_positive",
        severity="high",
        rationale="A rule hiding vendor mail in the AP clerk's mailbox, then a payment-change request from a lookalike domain: business email compromise staging, caught before the money moved."),

    # 13 — Low-and-slow password spray: tiny per-account counts, huge aggregate.
    _alert(
        "ALT-HW-013", "2026-11-18T21:26:08Z", "identity",
        "Microsoft Entra ID Protection",
        "Password spray: 1–3 failures per account across 412 accounts over 6 hours",
        src_ip="198.51.100.55",
        auth={"failed_attempts": 977, "distinct_users_targeted": 412,
              "successful_signins": 0, "user_agent": "Mozilla/5.0 (compatible; legacy)",
              "context": "per-account counts stay below every lockout threshold; cadence is machine-regular at ~11 seconds"},
        threat_intel={"ioc_match": True, "feed": "GreyNoise",
                      "verdict": "IP observed in password-spray campaigns"},
        scenario="handwritten_password_spray", label="true_positive",
        severity="medium",
        rationale="No single account looks attacked — that is the technique. One flagged IP, 412 accounts, machine-regular cadence, zero successes so far: a spray in progress."),

    # 14 — Golden ticket: forged TGT properties.
    _alert(
        "ALT-HW-014", "2026-11-19T01:11:39Z", "siem",
        "Splunk Enterprise Security",
        "Kerberos TGT presented with a 10-year lifetime and RC4 encryption",
        user="m.costa", user_display="Maya Costa", host="WS-1096",
        src_ip="10.30.8.14",
        auth={"protocol": "Kerberos", "ticket_lifetime_hours": 87600,
              "encryption": "RC4 (etype 23) where domain policy issues AES 10-hour TGTs",
              "context": "ticket presented for file and mail services; no corresponding AS-REQ on the DC"},
        scenario="handwritten_golden_ticket", label="true_positive",
        severity="critical",
        rationale="Domain policy issues 10-hour AES tickets; a 10-year RC4 TGT with no issuing exchange on the DC is forged — the krbtgt is compromised until proven otherwise."),

    # 15 — WMI lateral movement across workstations.
    _alert(
        "ALT-HW-015", "2026-11-19T03:58:24Z", "siem",
        "Splunk Enterprise Security",
        "Remote process creation via WMI from one workstation to eight hosts",
        user="v.moreau", user_display="Victor Moreau", host="WS-1120",
        src_ip="10.20.9.41",
        auth={"protocol": "NTLM", "distinct_hosts_authenticated": 8,
              "context": "WmiPrvSE spawned the same unsigned binary on each target within 6 minutes"},
        process={"name": "wmic.exe",
                 "path": "C:\\Windows\\System32\\wbem\\wmic.exe", "signed": True,
                 "command_line": "wmic /node:WS-1131 process call create"},
        scenario="handwritten_wmi_lateral_movement", label="true_positive",
        severity="high",
        rationale="One workstation remotely creating the same unsigned process on eight hosts via WMI in six minutes is lateral movement tooling, not administration — the account has no admin duties."),
]

ALERTS += [
    # 16 — Guest-account mass download minutes after an external share invite.
    _alert(
        "ALT-HW-016", "2026-11-19T06:44:51Z", "siem",
        "Splunk Enterprise Security",
        "Guest account downloaded 4,100 files from a Finance library within an hour of invite",
        user="guest_88412", user_display="External Guest (unverified tenant)",
        host=None, src_ip="203.0.113.201",
        network={"context": "4,100 GetObject-equivalent downloads from the Finance SharePoint library; invite sent by an internal account whose mailbox shows a forwarding rule",
                 "bytes_out": 890_000_000},
        auth={"action": "external sharing invitation accepted",
              "context": "inviting account is a finance analyst; no collaboration ticket references this guest"},
        scenario="handwritten_guest_mass_download", label="true_positive",
        severity="high",
        rationale="A brand-new guest pulling 890 MB from a Finance library within an hour, invited by an account that itself shows a forwarding rule: the share is the exfil channel."),

    # 17 — Exploit probes against a public demo instance, all blocked by the WAF.
    _alert(
        "ALT-HW-017", "2026-11-19T09:19:03Z", "siem",
        "Splunk Enterprise Security",
        "Exploit probe strings in web logs for the public demo instance",
        host="SRV-WEB-01", src_ip="192.0.2.200",
        network={"requests": 640, "payloads": "Log4Shell and path-traversal probe strings",
                 "context": "all requests returned 403 from the WAF; target is the internet-facing demo instance with no production data"},
        threat_intel={"ioc_match": True, "feed": "GreyNoise",
                      "verdict": "mass internet scanner, tags: web-exploit-probe"},
        scenario="handwritten_blocked_probe_noise", label="false_positive",
        severity="low",
        rationale="Real probe strings, but every request was WAF-blocked against a data-free demo instance by a known mass scanner: internet background radiation, not an incident."),

    # 18 — Authorised pentest running a week early.
    _alert(
        "ALT-HW-018", "2026-11-19T11:37:28Z", "siem",
        "Splunk Enterprise Security",
        "Exploitation attempts against web servers from an internal host",
        host="SRV-WEB-01", src_ip="10.30.0.15",
        network={"requests": 1750, "payloads": "SQLi and XSS probe strings",
                 "engagement": "PT-2026-021 authorised penetration test, engagement window opens Nov 24, scope: web tier",
                 "asset_inventory_note": "10.30.0.15 is the authorised Qualys scanner, weekly scan window Sat 01:00-05:00"},
        user="svc_scanner", user_display="Vulnerability Scanner Service",
        scenario="handwritten_pentest_wrong_week", label="benign_positive",
        severity="medium",
        rationale="The traffic is the authorised tester's, in scope — but the engagement window opens Nov 24 and today is Nov 19. Authorised people, unauthorised dates: verify with the engagement owner and log it; do not page IR."),

    # 19 — Backup job retry storm tripping the shadow-copy heuristic.
    _alert(
        "ALT-HW-019", "2026-11-19T14:02:47Z", "edr", "CrowdStrike Falcon",
        "Repeated shadow-copy access by a backup process over 3 hours",
        user="svc_backup", user_display="Backup Service Account",
        host="SRV-BACKUP-01",
        process={"name": "veeam.agent.exe",
                 "path": "C:\\Program Files\\Veeam\\veeam.agent.exe",
                 "signed": True, "publisher": "Veeam Software"},
        network={"schedule": "nightly 02:00 backup job, job id BKP-2214",
                 "shadow_copies_accessed": 132,
                 "context": "job log shows 41 failed-and-retried attempts against a locked volume between 02:00 and 05:10"},
        scenario="handwritten_backup_retry_storm", label="false_positive",
        severity="low",
        rationale="The shadow-copy count is forty times the usual job — because the job failed and retried 41 times against a locked volume. Signed Veeam agent, backup server, job log explains every touch."),

    # 20 — Sysadmin's signed inventory script sweeping the estate at midday.
    _alert(
        "ALT-HW-020", "2026-11-19T15:48:19Z", "edr", "CrowdStrike Falcon",
        "Single host executed a script remotely on 312 machines",
        user="p.novikova", user_display="Priya Novikova", host="SRV-APP-01",
        process={"name": "psexec.exe",
                 "path": "C:\\Windows\\System32\\psexec.exe", "signed": True,
                 "publisher": "Microsoft (Sysinternals)"},
        network={"context": "quarterly software-inventory sweep, ticket OPS-6102; payload is the signed inventory collector; runner is a domain admin on the infra team"},
        auth={"actor_is_admin": True, "change_ticket": "OPS-6102 (approved, window today 09:00-17:00)"},
        scenario="handwritten_admin_inventory_sweep", label="benign_positive",
        severity="low",
        rationale="Lateral-movement-shaped, but every element checks out: signed Sysinternals tool, domain-admin operator, approved ticket, inventory-collector payload, inside the window."),

    # 21 — Consultant signing in from a client site abroad, on file.
    _alert(
        "ALT-HW-021", "2026-11-19T18:25:36Z", "identity",
        "Microsoft Entra ID Protection",
        "Impossible travel: sign-ins from Dallas and Toronto 5 hours apart",
        user="h.lindqvist", user_display="Hana Lindqvist", host="LT-2091",
        auth={"signins": [{"location": "Dallas, US", "minutes_ago": 305},
                          {"location": "Toronto, CA", "minutes_ago": 0}],
              "travel_record_on_file": True,
              "travel_note": "client engagement in Toronto Nov 18-22, engagement letter on file",
              "device": "user's usual managed laptop", "mfa": "enrolled, push approved"},
        scenario="handwritten_consultant_travel", label="benign_positive",
        severity="low",
        rationale="The geography is a real flight, the engagement letter covers the Toronto dates, and the sign-in is MFA-approved from the user's managed laptop: work travel, not takeover."),

    # 22 — Break-glass account used during a declared outage.
    _alert(
        "ALT-HW-022", "2026-11-20T00:39:54Z", "identity", "Okta System Log",
        "Break-glass account interactive logon outside business hours",
        user="emergency_admin", user_display="Break-Glass Emergency Admin",
        host="SRV-DC-01", src_ip="10.30.2.9",
        auth={"logon_type": "interactive",
              "context": "declared incident INC-4471 (IdP outage) open at logon time; break-glass use is paged to the on-call lead per policy and acknowledged in the incident channel",
              "action": "interactive logon + IdP configuration change"},
        scenario="handwritten_break_glass", label="benign_positive",
        severity="medium",
        rationale="The break-glass account did exactly what it exists for, during a declared outage, with the policy-required page-out acknowledged. Real privileged activity, authorised — log and close the loop in the incident record."),

    # 23 — Red-team laptop running a standard offensive toolkit, in scope.
    _alert(
        "ALT-HW-023", "2026-11-20T09:51:12Z", "edr", "CrowdStrike Falcon",
        "Offensive security toolkit detected on a workstation",
        user="o.fischer", user_display="Omar Fischer", host="LT-2301",
        process={"name": "msfconsole", "path": "C:\\Tools\\metasploit\\msfconsole",
                 "signed": False},
        network={"context": "host is in the red-team device group; engagement PT-2026-019 covers internal testing this month",
                 "asset_inventory_note": "LT-2301 is a registered red-team laptop"},
        threat_intel={"ioc_match": True, "feed": "VirusTotal",
                      "verdict": "Metasploit framework — dual-use offensive tooling"},
        scenario="handwritten_redteam_toolkit", label="benign_positive",
        severity="medium",
        rationale="The detection is real and the tool is genuinely offensive — on a registered red-team laptop, inside an active engagement window. Authorised adversary simulation, not an adversary."),

    # 24 — Quarterly HR access-review export pulling every user record at 01:00.
    _alert(
        "ALT-HW-024", "2026-11-20T12:14:44Z", "siem",
        "Splunk Enterprise Security",
        "Bulk export of all user records from the HR system at 01:00",
        user="svc_hrsync", user_display="HR Sync Service Account",
        host="SRV-APP-02",
        network={"files_read": 48200,
                 "context": "quarterly access-review extract, scheduled job HRX-Q4, destination is the GRC platform service account"},
        process={"name": "hrsync.exe", "path": "C:\\Program Files\\HRIS\\hrsync.exe",
                 "signed": True, "publisher": "HRIS Vendor"},
        scenario="handwritten_hr_review_export", label="benign_positive",
        severity="low",
        rationale="Bulk HR data at 01:00 looks like theft until the schedule speaks: quarterly access-review extract, signed vendor binary, GRC destination, same job every quarter."),

    # 25 — Developer pushing a large model checkpoint to the company HF org.
    _alert(
        "ALT-HW-025", "2026-11-20T14:57:31Z", "siem",
        "Splunk Enterprise Security",
        "Large outbound upload to an external AI platform",
        user="l.park", user_display="Lucas Park", host="WS-1417",
        domain="huggingface.co", dst_ip="203.0.113.30",
        network={"bytes_out": 2_400_000_000, "destination": "huggingface.co/contoso-ml",
                 "upload_window_minutes": 55,
                 "context": "destination repository belongs to the company's verified ML organisation"},
        process={"name": "python.exe", "path": "C:\\Users\\l.park\\ml\\venv\\Scripts\\python.exe",
                 "signed": True},
        scenario="handwritten_model_checkpoint_push", label="benign_positive",
        severity="low",
        rationale="2.4 GB out is exfil-shaped; the destination is the company's own verified ML org and the user is on the ML team publishing a checkpoint: authorised release, not theft."),

    # 26 — Password-manager autofill against a stale alias after rotation.
    _alert(
        "ALT-HW-026", "2026-11-20T17:08:05Z", "identity",
        "Microsoft Entra ID Protection",
        "Repeated failed sign-ins for a single user on a legacy account alias",
        user="n.haddad", user_display="Nadia Haddad", host="LT-2066",
        src_ip="10.10.6.52",
        auth={"failed_attempts": 11, "successful_signins": 1,
              "device": "user's usual managed device", "location": "Dallas, US (usual)",
              "cause_note": "password was rotated this morning; failures are the password manager autofilling the pre-rotation secret against the legacy UPN alias; success follows the vault update"},
        scenario="handwritten_vault_autofill", label="false_positive",
        severity="low",
        rationale="Eleven failures then success from the usual device and desk, with a same-morning password rotation explaining the stale autofill: credential hygiene noise, not an attack."),

    # 27 — Game mod file with a generic heuristic detection, clean hash.
    _alert(
        "ALT-HW-027", "2026-11-20T19:42:57Z", "edr", "CrowdStrike Falcon",
        "Heuristic malware detection on a downloaded archive",
        user="e.dubois", user_display="Emma Dubois", host="WS-1502",
        process={"name": "modloader.dll", "path": "C:\\Users\\e.dubois\\Downloads\\mods\\modloader.dll",
                 "signed": False},
        threat_intel={"ioc_match": False, "feed": "VirusTotal",
                      "verdict": "generic heuristic only; file hash clean on 68 of 70 engines, matches the mod author's published release hash"},
        scenario="handwritten_game_mod_heuristic", label="false_positive",
        severity="low",
        rationale="One generic heuristic fired on an unsigned game mod whose hash matches the author's published release and is clean across the intel panel: a policy conversation about mods, not a malware incident."),

    # 28 — DLP flags a public dataset upload to the org's public research bucket.
    _alert(
        "ALT-HW-028", "2026-11-21T08:16:23Z", "siem",
        "Splunk Enterprise Security",
        "DLP: large upload classified as potential data exfiltration",
        user="r.nair", user_display="Raj Nair", host="WS-1330",
        dst_ip="198.51.100.14",
        network={"bytes_out": 640_000_000,
                 "destination": "s3://contoso-research-public",
                 "context": "payload is the public OpenRoads dataset (checksums match the public release); destination bucket is the organisation's public research bucket"},
        process={"name": "aws.exe", "path": "C:\\Program Files\\Amazon\\AWSCLIV2\\aws.exe",
                 "signed": True, "publisher": "Amazon"},
        scenario="handwritten_public_dataset_upload", label="false_positive",
        severity="low",
        rationale="The DLP saw volume and an external bucket; the payload checksums match a public dataset and the bucket is the org's own public research store: nothing sensitive moved."),

    # 29 — DNS volume that is the new filtering vendor's health checks.
    _alert(
        "ALT-HW-029", "2026-11-21T11:29:40Z", "siem",
        "Splunk Enterprise Security",
        "High-volume TXT DNS queries to a single external domain",
        host="SRV-APP-01", domain="health.dnsfilter-example.net",
        network={"dns_queries": 5200, "record_type": "TXT",
                 "avg_subdomain_length": 12, "unique_subdomains": 4,
                 "context": "queries originate from the DNS-filtering agent installed fleet-wide on Nov 15; subdomains are the vendor's fixed health-check names"},
        scenario="handwritten_dns_vendor_healthchecks", label="false_positive",
        severity="low",
        rationale="Volume without entropy: 5,200 queries but only 4 fixed, short health-check subdomains from the new filtering agent. Tunnelling needs unique high-entropy names; this is telemetry."),

    # 30 — 'Impossible travel' that is the corporate VPN egress relocating mid-day.
    _alert(
        "ALT-HW-030", "2026-11-21T14:03:16Z", "identity",
        "Microsoft Entra ID Protection",
        "Impossible travel: sign-ins from Dallas and Chicago 25 minutes apart",
        user="i.moreau", user_display="Ingrid Moreau", host="LT-2188",
        auth={"signins": [{"location": "Dallas, US", "minutes_ago": 25},
                          {"location": "Chicago, US", "minutes_ago": 0}],
              "device": "user's usual managed laptop", "mfa": "enrolled, push approved",
              "context": "both source IPs are corporate VPN egress ranges; the VPN provider migrated the Dallas egress pool to Chicago at midday (provider notice VPN-2211)"},
        scenario="handwritten_vpn_egress_relocation", label="false_positive",
        severity="low",
        rationale="The user never moved — the VPN egress did. Same device, MFA-approved, both IPs are corporate VPN ranges, and the provider's midday migration notice explains the geography jump."),
]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default="alerts_handwritten.jsonl")
    args = parser.parse_args()

    with open(args.out, "w", encoding="utf-8") as fh:
        for row in ALERTS:
            fh.write(json.dumps(row) + "\n")

    from collections import Counter
    print(f"Wrote {len(ALERTS)} hand-written alerts to {args.out}")
    print("Label distribution:",
          dict(Counter(r["ground_truth"]["label"] for r in ALERTS)))


if __name__ == "__main__":
    main()
