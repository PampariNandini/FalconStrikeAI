from getpass import getpass
from neo4j import GraphDatabase
from correlation_engine import correlate_attacks_and_alerts

URI = "bolt://172.29.48.1:7687"
USERNAME = "neo4j"

correlations = correlate_attacks_and_alerts()

password = getpass("Neo4j password: ")
driver = GraphDatabase.driver(URI, auth=(USERNAME, password))

try:
    with driver.session(database="neo4j") as session:
        result = session.run("""
            UNWIND $correlations AS item
            MERGE (c:AttackAlertCorrelation {event_id: item.event_id})
            SET c.event_type = item.event_type,
                c.username = item.username,
                c.resource = item.resource,
                c.alert_type = item.alert_type,
                c.severity = item.severity,
                c.correlation_status = item.correlation_status,
                c.data_type = 'SIMULATED'
            RETURN count(c) AS saved
        """, correlations=correlations)

        print("Correlations stored:", result.single()["saved"])
finally:
    driver.close()
