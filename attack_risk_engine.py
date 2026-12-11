
from neo4j import GraphDatabase
from getpass import getpass

URI = "bolt://172.29.48.1:7687"
USERNAME = "neo4j"
PASSWORD = getpass("Enter your Neo4j password: ")

def calculate_path_risk(permission, resource):
    score = 0

    permission_scores = {
        "ADMIN": 50,
        "WRITE": 30,
        "READ": 10
    }

    resource_scores = {
        "s3-production": 30,
        "ec2-production": 25
    }

    score += permission_scores.get(permission, 0)
    score += resource_scores.get(resource, 0)

    score = min(score, 100)

    if score >= 80:
        level = "CRITICAL"
    elif score >= 60:
        level = "HIGH"
    elif score >= 40:
        level = "MEDIUM"
    else:
        level = "LOW"

    return score, level


driver = GraphDatabase.driver(
    URI,
    auth=(USERNAME, PASSWORD)
)

try:
    driver.verify_connectivity()

    with driver.session(database="neo4j") as session:

        result = session.run("""
            MATCH (u:IAMUser)-[a:HAS_ACCESS]->(r:CloudResource)
            RETURN u.username AS username,
                   a.permission AS permission,
                   r.name AS resource
            ORDER BY username, resource
        """)

        print("\n===== FALCON STRIKE-AI =====")
        print("===== ATTACK PATH RISK REPORT =====\n")

        for record in result:
            score, level = calculate_path_risk(
                record["permission"],
                record["resource"]
            )

            print("IAM User:", record["username"])
            print("Permission:", record["permission"])
            print("Resource:", record["resource"])
            print("Risk Score:", str(score) + "/100")
            print("Risk Level:", level)
            print("-----------------------------")

finally:
    driver.close()
