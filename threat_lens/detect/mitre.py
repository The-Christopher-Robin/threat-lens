# MITRE ATT&CK tactic and technique reference used for rule mapping.
# Subset relevant to network/endpoint detection.

TACTICS = {
    "initial-access": {
        "id": "TA0001",
        "name": "Initial Access",
        "techniques": {
            "T1078": "Valid Accounts",
            "T1190": "Exploit Public-Facing Application",
            "T1133": "External Remote Services",
        },
    },
    "execution": {
        "id": "TA0002",
        "name": "Execution",
        "techniques": {
            "T1059": "Command and Scripting Interpreter",
            "T1059.001": "PowerShell",
        },
    },
    "persistence": {
        "id": "TA0003",
        "name": "Persistence",
        "techniques": {
            "T1098": "Account Manipulation",
            "T1136": "Create Account",
        },
    },
    "privilege-escalation": {
        "id": "TA0004",
        "name": "Privilege Escalation",
        "techniques": {
            "T1068": "Exploitation for Privilege Escalation",
            "T1078": "Valid Accounts",
        },
    },
    "defense-evasion": {
        "id": "TA0005",
        "name": "Defense Evasion",
        "techniques": {
            "T1070": "Indicator Removal",
            "T1070.001": "Clear Windows Event Logs",
            "T1562": "Impair Defenses",
        },
    },
    "credential-access": {
        "id": "TA0006",
        "name": "Credential Access",
        "techniques": {
            "T1110": "Brute Force",
            "T1110.001": "Password Guessing",
            "T1003": "OS Credential Dumping",
        },
    },
    "discovery": {
        "id": "TA0007",
        "name": "Discovery",
        "techniques": {
            "T1046": "Network Service Scanning",
            "T1087": "Account Discovery",
            "T1018": "Remote System Discovery",
        },
    },
    "lateral-movement": {
        "id": "TA0008",
        "name": "Lateral Movement",
        "techniques": {
            "T1021": "Remote Services",
            "T1021.001": "Remote Desktop Protocol",
            "T1021.002": "SMB/Windows Admin Shares",
            "T1570": "Lateral Tool Transfer",
        },
    },
    "collection": {
        "id": "TA0009",
        "name": "Collection",
        "techniques": {
            "T1005": "Data from Local System",
            "T1074": "Data Staged",
        },
    },
    "command-and-control": {
        "id": "TA0011",
        "name": "Command and Control",
        "techniques": {
            "T1071": "Application Layer Protocol",
            "T1573": "Encrypted Channel",
            "T1071.004": "DNS",
        },
    },
    "exfiltration": {
        "id": "TA0010",
        "name": "Exfiltration",
        "techniques": {
            "T1041": "Exfiltration Over C2 Channel",
            "T1048": "Exfiltration Over Alternative Protocol",
        },
    },
    "impact": {
        "id": "TA0040",
        "name": "Impact",
        "techniques": {
            "T1486": "Data Encrypted for Impact",
            "T1489": "Service Stop",
        },
    },
}


def get_tactic_name(tactic_key):
    t = TACTICS.get(tactic_key)
    return t["name"] if t else tactic_key


def get_technique_name(technique_id):
    for tactic in TACTICS.values():
        if technique_id in tactic["techniques"]:
            return tactic["techniques"][technique_id]
    return technique_id


def get_tactic_for_technique(technique_id):
    for key, tactic in TACTICS.items():
        if technique_id in tactic["techniques"]:
            return key
    return "unknown"
