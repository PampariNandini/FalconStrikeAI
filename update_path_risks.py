
from neo4j import GraphDatabase
from getpass import getpass

URI = "bolt://172.29.48.1:7687"
USERNAME = "neo4j"
PASSWORD = getpass("Enter your Neo4j password: ")

def calculate_path_risk(permission, resource):
    permission_scores = {
        "ADMIN": 50,
        "WRITE": 30,
        "READ": 10
    }

    resource_scores = {
        "s3-production": 30,
        "ec2-production": 25
    }

    score = permission_scores.get(permission, 0)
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
        """)

        paths = list(result)

        for record in paths:
            score, level = calculate_path_risk(
                record["permission"],
                record["resource"]
            )

            session.run("""
                MATCH (u:IAMUser {username: $username})
                      -[a:HAS_ACCESS {permission: $permission}]->
                      (r:CloudResource {name: $resource})
                SET a.risk_score = $score,
                    a.risk_level = $level
            """,
                username=record["username"],
                permission=record["permission"],
                resource=record["resource"],
                score=score,
                level=level
            )

        print("\nRisk scores saved successfully!")

        report = session.run("""
            MATCH (u:IAMUser)-[a:HAS_ACCESS]->(r:CloudResource)
            RETURN u.username AS username,
                   a.permission AS permission,
                   r.name AS resource,
                   a.risk_score AS risk_score,
                   a.risk_level AS risk_level
            ORDER BY username, resource
        """)

        print("\n===== STORED ATTACK PATH RISK REPORT =====\n")

        for record in report:
            print(
                record["username"],
                "|",
                record["permission"],
                "|",
                record["resource"],
                "|",
                record["risk_score"],
                "|",
                record["risk_level"]
            )

finally:
    driver.close()
