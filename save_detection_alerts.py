from getpass import getpass
from neo4j import GraphDatabase
from detection_engine import detect_security_events

URI = "bolt://172.29.48.1:7687"
USERNAME = "neo4j"

events = [
    {
        "event_id": "EVT-001",
        "event_type": "FAILED_LOGIN",
        "username": "user_01",
        "failed_attempts": 8
    },
    {
        "event_id": "EVT-002",
        "event_type": "UNUSUAL_IP",
        "username": "user_02",
        "known_ip": False
    },
    {
        "event_id": "EVT-003",
        "event_type": "PRIVILEGE_ESCALATION",
        "username": "user_03",
        "new_permission": "ADMIN",
        "resource": "s3-production"
    },
    {
        "event_id": "EVT-004",
        "event_type": "PUBLIC_RESOURCE_CHANGE",
        "username": "user_01",
        "public_access": True,
        "resource": "ec2-production"
    },
    {
        "event_id": "EVT-005",
        "event_type": "NORMAL_LOGIN",
        "username": "user_02"
    }
]

alerts = detect_security_events(events)

def main():
    password = getpass("Neo4j password: ")

    with GraphDatabase.driver(
        URI, auth=(USERNAME, password)
    ) as driver:
        driver.verify_connectivity()

        with driver.session(database="neo4j") as session:
            query = """
            UNWIND $alerts AS alert
            MERGE (a:SecurityAlert {event_id: alert.event_id})
            SET a.alert_type = alert.alert_type,
                a.severity = alert.severity,
                a.username = alert.username,
                a.resource = alert.resource,
                a.description = alert.description,
                a.detected_at = alert.detected_at,
                a.data_type = 'SIMULATED'
            RETURN count(a) AS saved
            """

            result = session.run(query, alerts=alerts).single()
            print(f"Successfully stored {result['saved']} detection alerts.")

if __name__ == "__main__":
    main()
