from getpass import getpass
from neo4j import GraphDatabase
from attack_simulator import generate_attack_scenarios
from detection_engine import detect_security_events

URI = "bolt://172.29.48.1:7687"
USERNAME = "neo4j"

events = generate_attack_scenarios()
alerts = detect_security_events(events)

password = getpass("Neo4j password: ")
driver = GraphDatabase.driver(URI, auth=(USERNAME, password))

try:
    with driver.session(database="neo4j") as session:
        result = session.run("""
            UNWIND $alerts AS alert
            MERGE (a:SecurityAlert {event_id: alert.event_id})
            SET a.alert_type = alert.alert_type,
                a.severity = alert.severity,
                a.username = alert.username,
                a.resource = alert.resource,
                a.description = alert.description,
                a.detected_at = alert.detected_at,
                a.data_type = 'SIMULATED',
                a.source = 'ATTACK_SIMULATOR'
            RETURN count(a) AS saved
        """, alerts=alerts)

        print(f"Simulation alerts stored: {result.single()['saved']}")
finally:
    driver.close()
