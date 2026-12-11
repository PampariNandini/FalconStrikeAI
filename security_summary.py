
from neo4j import GraphDatabase
from getpass import getpass

URI = "bolt://172.29.48.1:7687"
USERNAME = "neo4j"
PASSWORD = getpass("Enter your Neo4j password: ")

driver = GraphDatabase.driver(
    URI,
    auth=(USERNAME, PASSWORD)
)

try:
    driver.verify_connectivity()

    with driver.session(database="neo4j") as session:

        users = session.run("""
            MATCH (u:IAMUser)
            RETURN count(u) AS total
        """).single()["total"]

        resources = session.run("""
            MATCH (r:CloudResource)
            RETURN count(r) AS total
        """).single()["total"]

        paths = session.run("""
            MATCH (:IAMUser)-[a:HAS_ACCESS]->(:CloudResource)
            RETURN count(a) AS total
        """).single()["total"]

        risks = session.run("""
            MATCH ()-[a:HAS_ACCESS]->()
            RETURN a.risk_level AS level, count(a) AS total
        """)

        risk_counts = {
            "CRITICAL": 0,
            "HIGH": 0,
            "MEDIUM": 0,
            "LOW": 0
        }

        for record in risks:
            if record["level"] in risk_counts:
                risk_counts[record["level"]] = record["total"]

        remediations = session.run("""
            MATCH ()-[a:HAS_ACCESS]->()
            WHERE a.recommendation IS NOT NULL
            RETURN count(a) AS total
        """).single()["total"]

        print("\n===================================")
        print("       FALCON STRIKE-AI")
        print("       SOC SECURITY SUMMARY")
        print("===================================\n")

        print("Total IAM Users:", users)
        print("Total Cloud Resources:", resources)
        print("Total Access Paths:", paths)

        print("\n----- RISK DISTRIBUTION -----")
        for level, count in risk_counts.items():
            print(level + ":", count)

        print("\n----- REMEDIATION STATUS -----")
        print("Recommendations Generated:", remediations)

        print("\n===================================")
        print("       END OF SECURITY REPORT")
        print("===================================")

finally:
    driver.close()
