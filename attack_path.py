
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

        query = """
        MATCH (u:IAMUser)-[a:HAS_ACCESS]->(r:CloudResource)
        WHERE a.permission IN ['ADMIN', 'WRITE']
        RETURN u.username AS username,
               u.risk_level AS risk_level,
               a.permission AS permission,
               r.name AS resource
        ORDER BY u.username
        """

        results = session.run(query)

        print("\n===== FALCON STRIKE-AI =====")
        print("===== ATTACK PATH ANALYSIS =====\n")

        count = 0

        for record in results:
            count += 1

            print("IAM User:", record["username"])
            print("Risk Level:", record["risk_level"])
            print("Permission:", record["permission"])
            print("Cloud Resource:", record["resource"])
            print("Finding: Potentially risky access path")
            print("-----------------------------")

        print("\nTotal risky access paths:", count)

finally:
    driver.close()
