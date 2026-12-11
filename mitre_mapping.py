# ==========================================
# FALCON STRIKE-AI
# MITRE ATT&CK MAPPING ENGINE
# ==========================================

MITRE_MAPPINGS = {
    "ADMIN": {
        "technique_id": "T1098",
        "technique_name": "Account Manipulation",
        "tactic": "Persistence",
        "description": (
            "Excessive administrative permissions could allow "
            "an attacker with account access to modify accounts."
        )
    },
    "WRITE": {
        "technique_id": "T1485",
        "technique_name": "Data Destruction",
        "tactic": "Impact",
        "description": (
            "Unrestricted write permissions could be abused "
            "to modify or destroy cloud data."
        )
    },
    "READ": {
        "technique_id": "T1530",
        "technique_name": "Data from Cloud Storage",
        "tactic": "Collection",
        "description": (
            "Excessive read permissions could expose sensitive "
            "data stored in cloud resources."
        )
    }
}


def map_mitre_technique(permission):
    permission = permission.upper()

    mapping = MITRE_MAPPINGS.get(permission)

    if not mapping:
        return {
            "technique_id": "N/A",
            "technique_name": "No mapping available",
            "tactic": "N/A",
            "description": "Review the permission manually."
        }

    return mapping


def generate_mitre_report(username, permission, resource):
    mapping = map_mitre_technique(permission)

    print("\n===== MITRE ATT&CK THREAT MAPPING =====")
    print("Data Type: SIMULATED")
    print(f"Username: {username}")
    print(f"Permission: {permission}")
    print(f"Resource: {resource}")
    print(f"Technique ID: {mapping['technique_id']}")
    print(f"Technique: {mapping['technique_name']}")
    print(f"Tactic: {mapping['tactic']}")
    print(f"Description: {mapping['description']}")


if __name__ == "__main__":
    generate_mitre_report(
        username="user_01",
        permission="ADMIN",
        resource="s3-production"
    )
