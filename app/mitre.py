"""MITRE ATT&CK labels for alarms: what an attacker does, in words others know. Checked against ATT&CK v20 (October 2026).

The alarm level stays aunox's own: ATT&CK says what happens, not how bad it is. When ATT&CK changes, this table is
the only place to update.
(c) 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.
"""

VERSION = "20"
TECHNIQUES = {
    "T1595": ("Active Scanning", "Reconnaissance"),
    "T1595.003": ("Wordlist Scanning", "Reconnaissance"),
    "T1110": ("Brute Force", "Credential Access"),
    "T1046": ("Network Service Discovery", "Discovery"),
    "T1110.001": ("Password Guessing", "Credential Access"),
    "T1110.003": ("Password Spraying", "Credential Access"),
    "T1078": ("Valid Accounts", "Initial Access"),
}


def ids(rule: str, source_inside: bool, why: str = "") -> list[str]:
    out = []
    if rule in ("vertical_scan", "horizontal_scan"):
        out.append("T1046" if source_inside else "T1595")
    elif rule in ("failed_logins", "account_attack"):
        out.append("T1110.001")
    elif rule == "password_spraying":
        out.append("T1110.003")
    elif rule == "web_logins":
        out.append("T1110")
    elif rule == "web_scan":
        out.append("T1046" if source_inside else "T1595.003")
    if why == "guessed":                 # got in after the failed attempts
        out.append("T1078")
    return out


def labels(rule: str, source_inside: bool, why: str = "") -> list[dict]:
    return [{"id": i, "name": TECHNIQUES[i][0], "tactic": TECHNIQUES[i][1],
             "url": f"https://attack.mitre.org/techniques/{i.replace('.', '/')}/"} for i in ids(rule, source_inside, why)]
