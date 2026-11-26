"""MITRE ATT&CK mapping + simple response playbooks."""
from __future__ import annotations

import re

# technique id -> (name, tactic)
TECHNIQUES = {
    "T1595": ("Active Scanning", "Reconnaissance"),
    "T1190": ("Exploit Public-Facing Application", "Initial Access"),
    "T1078": ("Valid Accounts", "Initial Access"),
    "T1059": ("Command and Scripting Interpreter", "Execution"),
    "T1136": ("Create Account", "Persistence"),
    "T1098": ("Account Manipulation", "Persistence"),
    "T1548": ("Abuse Elevation Control Mechanism", "Privilege Escalation"),
    "T1070": ("Indicator Removal", "Defense Evasion"),
    "T1110": ("Brute Force", "Credential Access"),
    "T1110.003": ("Password Spraying", "Credential Access"),
    "T1046": ("Network Service Discovery", "Discovery"),
    "T1021": ("Remote Services", "Lateral Movement"),
    "T1071": ("Application Layer Protocol", "Command and Control"),
    "T1041": ("Exfiltration Over C2 Channel", "Exfiltration"),
}

PLAYBOOK = {
    "Reconnaissance": ["Block or rate-limit the source IP at the WAF/firewall",
                       "Review exposed paths and services the scanner touched"],
    "Initial Access": ["Block the source IP and review the targeted endpoint/account",
                       "Patch or virtual-patch the exploited application",
                       "Check for follow-on activity from the same source"],
    "Credential Access": ["Block the source IP (or enable fail2ban)",
                          "Force password reset / lock targeted accounts",
                          "Enforce MFA and disable password SSH where possible"],
    "Privilege Escalation": ["Confirm the sudo/elevation was authorised with the user",
                             "Review commands run in the privileged session"],
    "Persistence": ["Verify the new/changed account with its owner; disable if unknown",
                    "Audit SSH authorized_keys, cron and systemd units"],
    "Execution": ["Isolate the host and capture a process list / memory if needed"],
}
DEFAULT_PLAYBOOK = ["Triage the alert, validate against context, escalate if confirmed"]


def lookup(technique_id: str | None) -> dict:
    """Return {'id','name','tactic'} for a technique id (falls back to parent technique)."""
    if technique_id:
        tid = str(technique_id).upper()
        for key in (tid, tid.split(".")[0]):
            if key in TECHNIQUES:
                name, tactic = TECHNIQUES[key]
                return {"id": tid, "name": name, "tactic": tactic}
        return {"id": tid, "name": "Unknown technique", "tactic": "Unmapped"}
    return {"id": None, "name": "Unmapped", "tactic": "Unmapped"}


def from_sigma_tags(tags) -> str | None:
    """Extract the first technique id from Sigma tags like 'attack.t1190'."""
    for tag in tags or []:
        m = re.fullmatch(r"attack\.(t\d{4}(?:\.\d{3})?)", str(tag), re.I)
        if m:
            return m.group(1).upper()
    return None


def playbook(tactic: str | None) -> list[str]:
    return PLAYBOOK.get(tactic or "", DEFAULT_PLAYBOOK)
