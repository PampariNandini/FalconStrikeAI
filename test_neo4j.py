
from neo4j import GraphDatabase

URI = "neo4j://172.29.48.1:7687"
USERNAME = "neo4j"
PASSWORD = "Nandinii@2007"

users = [
    {
        "username": "user_01",
        "permission": "admin",
        "public_access": True,
        "risk_score": 100,
        "risk_level": "CRITICAL"
    },
    {
        "username": "user_02",
        "permission": "read",
        "public_access": False,
        "risk_score": 30,
        "risk_level": "LOW"
    },
    {
        "username": "user_03",
        "permission": "write",
        "public_access": True,
        "risk_score": 70,
        "risk_level": "HIGH"
    }
]

driver = GraphDatabase.driver(
    URI,
    auth=(USERNAME, PASSWORD)
)

try:
    driver.verify_connectivity()

    with driver.session(database="neo4j") as session:

        for user in users:
            session.run(
                """
                MERGE (u:IAMUser {username: $username})
                SET u.permission_level = $permission,
                    u.public_access = $public_access,
                    u.risk_score = $risk_score,
                    u.risk_level = $risk_level,
                    u.simulated = true
                """,
                **user
            )

        print("All IAM users stored successfully!")

        result = session.run(
            """
            MATCH (u:IAMUser)
            RETURN u.username AS username,
                   u.risk_score AS score,
                   u.risk_level AS risk
            ORDER BY u.username
            """
        )

        print("\n===== FALCON STRIKE-AI GRAPH REPORT =====")

        for record in result:
            print(
                record["username"],
                "| Risk:", record["score"],
                "| Level:", record["risk"]
            )

finally:
    driver.close()
