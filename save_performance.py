from getpass import getpass
from neo4j import GraphDatabase
from validate_detections import (
    tp, fp, tn, fn, total,
    accuracy, precision, recall, processing_time
)

URI = "bolt://172.29.48.1:7687"
USERNAME = "neo4j"

password = getpass("Neo4j password: ")

driver = GraphDatabase.driver(
    URI,
    auth=(USERNAME, password)
)

try:
    with driver.session(database="neo4j") as session:
        result = session.run("""
            CREATE (p:DetectionPerformance {
                environment: 'SIMULATED',
                total_events: $total,
                true_positives: $tp,
                false_positives: $fp,
                true_negatives: $tn,
                false_negatives: $fn,
                accuracy: $accuracy,
                precision: $precision,
                recall: $recall,
                processing_time_ms: $processing_time
            })
            RETURN p.total_events AS saved
        """,
        total=total,
        tp=tp,
        fp=fp,
        tn=tn,
        fn=fn,
        accuracy=accuracy,
        precision=precision,
        recall=recall,
        processing_time=processing_time)

        print(f"Performance metrics saved: {result.single()['saved']} events.")

finally:
    driver.close()
