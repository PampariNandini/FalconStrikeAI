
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

        result = session.run("""
            MATCH (u:IAMUser)-[a:HAS_ACCESS]->(r:CloudResource)
            WHERE a.risk_level IN ['HIGH', 'CRITICAL']
            RETURN u.username AS username,
                   a.permission AS permission,
                   r.name AS resource,
                   a.risk_score AS score,
                   a.risk_level AS level
            ORDER BY a.risk_score DESC
        """)

        print("\n===== FALCON STRIKE-AI =====")
        print("===== HIGH-RISK ATTACK PATHS =====\n")

        count = 0

        for record in result:
            count += 1

            print("IAM User:", record["username"])
            print("Permission:", record["permission"])
            print("Resource:", record["resource"])
            print("Risk Score:", record["score"], "/100")
            print("Risk Level:", record["level"])
            print("Recommendation: Review permissions and apply least privilege.")
            print("-----------------------------")

        print("\nTotal high-risk paths:", count)

finally:
    driver.close()
