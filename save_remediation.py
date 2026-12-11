
from neo4j import GraphDatabase
from getpass import getpass

URI = "bolt://172.29.48.1:7687"
USERNAME = "neo4j"
PASSWORD = getpass("Enter your Neo4j password: ")


def generate_recommendation(permission, level):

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
        recommendation = "Review whether this access is still required."

    priority = "URGENT" if level == "CRITICAL" else "HIGH"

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
        """)

        paths = list(result)

        for record in paths:

            recommendation, priority = generate_recommendation(
                record["permission"],
                record["level"]
            )

            session.run("""
                MATCH (u:IAMUser {username: $username})
                      -[a:HAS_ACCESS {permission: $permission}]->
                      (r:CloudResource {name: $resource})

                SET a.recommendation = $recommendation,
                    a.remediation_priority = $priority
            """,
                username=record["username"],
                permission=record["permission"],
                resource=record["resource"],
                recommendation=recommendation,
                priority=priority
            )

        print("\nRemediation recommendations saved successfully!")

        report = session.run("""
            MATCH (u:IAMUser)-[a:HAS_ACCESS]->(r:CloudResource)
            WHERE a.recommendation IS NOT NULL
            RETURN u.username AS username,
                   r.name AS resource,
                   a.risk_level AS risk,
                   a.remediation_priority AS priority,
                   a.recommendation AS recommendation
            ORDER BY a.risk_score DESC
        """)

        print("\n===== STORED REMEDIATION REPORT =====\n")

        for record in report:
            print("User:", record["username"])
            print("Resource:", record["resource"])
            print("Risk:", record["risk"])
            print("Priority:", record["priority"])
            print("Recommendation:", record["recommendation"])
            print("-----------------------------")

finally:
    driver.close()
