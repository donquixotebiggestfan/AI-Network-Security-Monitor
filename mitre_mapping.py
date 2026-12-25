# Stores the MITRE ATT&CK information that matches our detector's threat types.
MITRE_MAPPINGS = {
    "Port Scan": {
        "technique_id": "T1046",
        "technique_name": "Network Service Discovery",
        "description": "An attacker may scan systems to discover available network services."
    },

    "Repeated Connection Attempts": {
        "technique_id": "T1110",
        "technique_name": "Brute Force",
        "description": "An attacker may repeatedly attempt to access a service or account."
    }
}


# Look up the MITRE ATT&CK information for a detected threat.
def get_mitre_info(threat_type):

    # If we know this threat type, return its MITRE information.
    if threat_type in MITRE_MAPPINGS:
        return MITRE_MAPPINGS[threat_type]

    # If there is no mapping, return None.
    return None