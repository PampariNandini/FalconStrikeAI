from neo4j import GraphDatabase
from getpass import getpass
from datetime import datetime, timezone

URI = "bolt://172.29.48.1:7687"
USERNAME = "neo4j"
DATABASE = "neo4j"

PLAYBOOKS = {
    "BRUTE_FORCE_INDICATOR": {
        "priority": "P2",
        "score": 75,
        "actions": [
            "Review authentication logs.",
            "Check repeated login failures and affected accounts.",
            "Recommend rate limiting or account lockout.",
            "Strengthen authentication controls."
        ]
    },
    "UNUSUAL_IP_ACCESS": {
        "priority": "P2",
        "score": 70,
        "actions": [
            "Verify the source IP address.",
            "Review access history for the affected identity.",
            "Check whether the access was authorized.",
            "Recommend restricting access to approved networks."
        ]
    },
    "PRIVILEGE_ESCALATION": {
        "priority": "P1",
        "score": 95,
        "actions": [
            "Review IAM permission changes.",
            "Identify who authorized the permission change.",
            "Recommend removing unnecessary administrator privileges.",
            "Audit affected identity permissions."
        ]
    },
    "PUBLIC_RESOURCE_EXPOSURE": {
        "priority": "P1",
        "score": 95,
        "actions": [
            "Review the resource's public-access configuration.",
            "Identify the change that enabled public access.",
            "Recommend restricting access to authorized principals.",
            "Verify access policies after remediation."
        ]
    }
}

def main():
    password = getpass("Neo4j password: ")
    driver = GraphDatabase.driver(URI, auth=(USERNAME, password))

    try:
        with driver.session(database=DATABASE) as session:
            result = session.run("""
                MATCH (c:AttackAlertCorrelation)
                WHERE c.severity IN ['HIGH', 'CRITICAL']
                RETURN properties(c) AS finding
                ORDER BY c.event_id
            """)

            findings = [record["finding"] for record in result]

            if not findings:
                print("No eligible findings found.")
                return

            saved = 0

            for finding in findings:
                event_id = finding.get("event_id")
                alert_type = finding.get("alert_type", "")
                severity = finding.get("severity", "UNKNOWN")
                username = finding.get("username", "Unknown")
                resource = finding.get("resource", "Unknown")

                playbook = PLAYBOOKS.get(alert_type)

                if not event_id or not playbook:
                    print("Skipped unsupported finding:", event_id, alert_type)
                    continue

                actions = playbook["actions"]
                generated_at = datetime.now(timezone.utc).isoformat()

                session.run("""
                    MATCH (c:AttackAlertCorrelation {event_id: $event_id})
                    MERGE (t:IncidentTriage {event_id: $event_id})
                    SET t.alert_type = $alert_type,
                        t.severity = $severity,
                        t.priority = $priority,
                        t.triage_score = $score,
                        t.username = $username,
                        t.resource = $resource,
                        t.recommended_actions = $actions,
                        t.status = 'OPEN',
                        t.data_type = 'SIMULATED',
                        t.generated_at = $generated_at
                    MERGE (c)-[:HAS_TRIAGE]->(t)
                """,
                    event_id=event_id,
                    alert_type=alert_type,
                    severity=severity,
                    priority=playbook["priority"],
                    score=playbook["score"],
                    username=username,
                    resource=resource,
                    actions=actions,
                    generated_at=generated_at
                )

                saved += 1

                print("\nEvent:", event_id)
                print("Alert:", alert_type)
                print("Severity:", severity)
                print("Priority:", playbook["priority"])
                print("Triage Score:", str(playbook["score"]) + "/100")
                print("Status: OPEN")
                print("Recommended Actions:")
                for action in actions:
                    print("-", action)

            print("\n===== INCIDENT TRIAGE SUMMARY =====")
            print("Findings processed:", len(findings))
            print("Triage records saved:", saved)
            print("Response execution: DISABLED (recommendations only)")

    finally:
        driver.close()

if __name__ == "__main__":
    main()
