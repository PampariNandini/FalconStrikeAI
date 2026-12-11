
from neo4j import GraphDatabase
from getpass import getpass

URI = "bolt://172.29.48.1:7687"
USERNAME = "neo4j"
PASSWORD = getpass("Enter your Neo4j password: ")


def generate_recommendation(permission, resource, level):

    if permission == "ADMIN":
        recommendation = (
            "Replace unnecessary ADMIN access with "
            "the minimum required permissions."
        )

    elif permission == "WRITE":
        recommendation = (
            "Review WRITE access and restrict it to "
            "approved operations only."
        )

    else:
        recommendation = (
            "Review whether this access is still required."
        )

    if level == "CRITICAL":
        priority = "URGENT"
    elif level == "HIGH":
        priority = "HIGH"
    else:
        priority = "NORMAL"

    return recommendation, priority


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
                   a.risk_level AS level,
                   a.risk_score AS score
            ORDER BY a.risk_score DESC
        """)

        print("\n===== FALCON STRIKE-AI =====")
        print("===== AUTOMATED REMEDIATION REPORT =====\n")

        for record in result:

            recommendation, priority = generate_recommendation(
                record["permission"],
                record["resource"],
                record["level"]
            )

            print("IAM User:", record["username"])
            print("Resource:", record["resource"])
            print("Risk:", record["level"])
            print("Risk Score:", record["score"])
            print("Priority:", priority)
            print("Recommended Fix:", recommendation)
            print("-----------------------------")

finally:
    driver.close()
